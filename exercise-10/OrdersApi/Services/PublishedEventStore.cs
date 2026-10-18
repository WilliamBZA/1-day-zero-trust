using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace OrdersApi.Services;

/// <summary>
/// One message this API put on the bus, as <see cref="RecordingServiceBusSender"/> saw it
/// leave, described the way a broker operator would see it: how big the body is, whether
/// it is readable, which key id it names and which fields are in clear. Kept so the Audit
/// log can follow it to the Reports Service's verdict by message id.
/// </summary>
public sealed record class PublishedEvent
{
	/// <summary>Identifies the event inside this API; the message id may be missing.</summary>
	public required string Id { get; init; }

	/// <summary>Null when the publishing code set none.</summary>
	public string? MessageId { get; init; }

	/// <summary>The message subject, or <c>orders</c> when it has none: <c>resend</c>, <c>test:tamperedCiphertext</c>.</summary>
	public required string Kind { get; init; }

	public required string Actor { get; init; }

	/// <summary>Only known while the body is readable JSON.</summary>
	public int? OrderCount { get; init; }

	public required DateTimeOffset PublishedAt { get; init; }
	public string? ContentType { get; init; }

	public required bool IsEmpty { get; init; }
	public required bool IsJson { get; init; }
	public required int BodyLength { get; init; }

	/// <summary>The <c>x-key-id</c> application property; null when it is missing or blank.</summary>
	public string? KeyId { get; init; }

	/// <summary>True when the JSON body has an <c>EncryptedPayload</c> field.</summary>
	public required bool HasEncryptedPayload { get; init; }

	/// <summary>Top-level fields of a JSON body that carry a value (the envelope's own encrypted field excluded).</summary>
	public required string[] ReadableFields { get; init; }

	/// <summary>Top-level fields that are null because their value moved into <c>EncryptedPayload</c>.</summary>
	public required string[] HiddenFields { get; init; }

	/// <summary>The message body, ciphertext or JSON. Never serialised to callers.</summary>
	[JsonIgnore]
	public string Body { get; init; } = string.Empty;

	public string? ResendOf { get; init; }
	public DateTimeOffset? OriginalPublishedAt { get; init; }
}

public sealed class PublishedEventStore
{
	private const int Capacity = 50;

	private readonly Lock _gate = new();
	private readonly List<PublishedEvent> _events = [];

	/// <summary>Newest first.</summary>
	public IReadOnlyList<PublishedEvent> All
	{
		get
		{
			lock (_gate)
			{
				return [.. _events];
			}
		}
	}

	public PublishedEvent? Find(string Id)
	{
		lock (_gate)
		{
			return _events.FirstOrDefault(Entry => Entry.Id == Id);
		}
	}

	public PublishedEvent? FindByMessageId(string MessageId)
	{
		lock (_gate)
		{
			return _events.FirstOrDefault(Entry => Entry.MessageId == MessageId);
		}
	}

	/// <summary>Marks a recorded event as the resend of an earlier one.</summary>
	public PublishedEvent? MarkResend(string MessageId, string ResendOf, DateTimeOffset OriginalPublishedAt)
	{
		lock (_gate)
		{
			var Index = _events.FindIndex(Entry => Entry.MessageId == MessageId);

			if (Index < 0)
				return null;

			return _events[Index] = _events[Index] with { ResendOf = ResendOf, OriginalPublishedAt = OriginalPublishedAt };
		}
	}

	/// <summary>Forgets an event whose send failed, so the Audit log never shows a message that was not published.</summary>
	public void Remove(PublishedEvent Entry)
	{
		lock (_gate)
		{
			_events.Remove(Entry);
		}
	}

	/// <summary>
	/// Records a message on its way to the broker. Describes the body as an observer of
	/// the queue would see it; nothing is decrypted or validated here.
	/// </summary>
	public PublishedEvent Record(
		string? MessageId,
		string Kind,
		string Actor,
		string? ContentType,
		string Body,
		IDictionary<string, object> Properties)
	{
		var KeyId = Properties.TryGetValue("x-key-id", out var Value) ? Value?.ToString() : null;

		if (string.IsNullOrWhiteSpace(KeyId))
			KeyId = null;

		var IsEmpty = Body.Length == 0;
		var Fields  = IsEmpty ? null : ReadEnvelope(Body);

		var Entry = new PublishedEvent
		{
			Id                  = Guid.NewGuid().ToString("N"),
			MessageId           = MessageId,
			Kind                = Kind,
			Actor               = Actor,
			OrderCount          = Fields?.OrderCount,
			PublishedAt         = DateTimeOffset.UtcNow,
			ContentType         = ContentType,
			IsEmpty             = IsEmpty,
			IsJson              = Fields is not null,
			BodyLength          = Encoding.UTF8.GetByteCount(Body),
			KeyId               = KeyId,
			HasEncryptedPayload = Fields?.HasEncryptedPayload ?? false,
			ReadableFields      = Fields?.Readable ?? [],
			HiddenFields        = Fields?.Hidden ?? [],
			Body                = Body
		};

		lock (_gate)
		{
			_events.Insert(0, Entry);

			if (_events.Count > Capacity)
				_events.RemoveRange(Capacity, _events.Count - Capacity);
		}

		return Entry;
	}

	private sealed record Envelope(int? OrderCount, bool HasEncryptedPayload, string[] Readable, string[] Hidden);

	/// <summary>Reads the top-level fields of a JSON object body; null when the body is not one.</summary>
	private static Envelope? ReadEnvelope(string Body)
	{
		try
		{
			using var Document = JsonDocument.Parse(Body);

			if (Document.RootElement.ValueKind != JsonValueKind.Object)
				return null;

			int? OrderCount = null;
			var HasPayload  = false;
			List<string> Readable = [];
			List<string> Hidden   = [];

			foreach (var Property in Document.RootElement.EnumerateObject())
			{
				if (Property.Name.Equals("EncryptedPayload", StringComparison.OrdinalIgnoreCase))
				{
					HasPayload = Property.Value.ValueKind == JsonValueKind.String;
					continue;
				}

				if (Property.Value.ValueKind == JsonValueKind.Null)
					Hidden.Add(Property.Name);
				else
					Readable.Add(Property.Name);

				if (Property.Name.Equals("OrderCount", StringComparison.OrdinalIgnoreCase) && Property.Value.TryGetInt32(out var Count))
					OrderCount = Count;
			}

			// Null fields only count as hidden when a payload really carries their values.
			return new Envelope(OrderCount, HasPayload, [.. Readable], HasPayload ? [.. Hidden] : []);
		}
		catch (JsonException)
		{
			return null;
		}
	}
}
