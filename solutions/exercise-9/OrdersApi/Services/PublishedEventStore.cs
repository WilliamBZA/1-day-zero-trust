using System.IdentityModel.Tokens.Jwt;
using System.Globalization;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace OrdersApi.Services;

/// <summary>
/// One message this API put on the bus, as <see cref="RecordingServiceBusSender"/> saw it
/// leave. Kept so the Audit log can follow it to the Reports Service's verdict by message id.
/// </summary>
public sealed record class PublishedEvent
{
	/// <summary>Identifies the event inside this API; the message id may be missing.</summary>
	public required string Id { get; init; }

	/// <summary>Null when the publishing code set none.</summary>
	public string? MessageId { get; init; }

	/// <summary>The message subject, or <c>orders</c> when it has none: <c>resend</c>, <c>test:forgedSender</c>, ...</summary>
	public required string Kind { get; init; }

	public required string Actor { get; init; }
	public int? OrderCount { get; init; }
	public required DateTimeOffset PublishedAt { get; init; }
	public string? ContentType { get; init; }

	/// <summary>True when the body carries a service token.</summary>
	public required bool Signed { get; init; }

	/// <summary>The service token's <c>sub</c>: who signed the message.</summary>
	public string? SenderSubject { get; init; }

	public string? ServiceTokenJti { get; init; }

	/// <summary>The send time the sender signed into the service token.</summary>
	public DateTimeOffset? ServiceTokenSignedAt { get; init; }

	/// <summary>True when the service token's <c>jti</c> is the message id the broker was given.</summary>
	public bool MessageIdBound { get; init; }

	/// <summary>The user token's window; null while the body carries no readable user token.</summary>
	public DateTime? TokenValidFrom { get; init; }

	public DateTime? TokenValidTo { get; init; }

	/// <summary>The JSON message body, tokens included. Never serialised to callers.</summary>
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

	/// <summary>
	/// Records a message on its way to the broker. Reads what it can from the JSON body
	/// without depending on the <c>ReportsMessage</c> model, which an exercise changes.
	/// A body that is not JSON, or tokens that do not parse, leave those fields empty.
	/// </summary>
	public PublishedEvent Record(
		string? MessageId,
		string Kind,
		string Actor,
		string? ContentType,
		string Body,
		IDictionary<string, object> Properties)
	{
		int? OrderCount = null;
		string? ServiceToken = null;
		string? UserToken = null;

		try
		{
			using var Document = JsonDocument.Parse(Body);

			if (Document.RootElement.ValueKind == JsonValueKind.Object)
			{
				foreach (var Property in Document.RootElement.EnumerateObject())
				{
					if (Property.Name.Equals("OrderCount", StringComparison.OrdinalIgnoreCase) && Property.Value.TryGetInt32(out var Count))
						OrderCount = Count;
					else if (Property.Name.Equals("ServiceToken", StringComparison.OrdinalIgnoreCase) && Property.Value.ValueKind == JsonValueKind.String)
						ServiceToken = Property.Value.GetString();
					else if (Property.Name.Equals("OboToken", StringComparison.OrdinalIgnoreCase) && Property.Value.ValueKind == JsonValueKind.String)
						UserToken = Property.Value.GetString();
				}
			}
		}
		catch (JsonException)
		{
		}

		var Service = TryRead(ServiceToken);
		var User    = TryRead(UserToken);

		var Entry = new PublishedEvent
		{
			Id                   = Guid.NewGuid().ToString("N"),
			MessageId            = MessageId,
			Kind                 = Kind,
			Actor                = Actor,
			OrderCount           = OrderCount,
			PublishedAt          = DateTimeOffset.UtcNow,
			ContentType          = ContentType,
			Signed               = !string.IsNullOrEmpty(ServiceToken),
			SenderSubject        = Service?.Subject,
			ServiceTokenJti      = Service?.Id,
			ServiceTokenSignedAt = ReadSignedAt(Service),
			MessageIdBound       = Service is not null && MessageId is not null && Service.Id == MessageId,
			TokenValidFrom       = User is null || User.ValidFrom == DateTime.MinValue ? null : User.ValidFrom,
			TokenValidTo         = User is null || User.ValidTo == DateTime.MinValue ? null : User.ValidTo,
			Body                 = Body
		};

		lock (_gate)
		{
			_events.Insert(0, Entry);

			if (_events.Count > Capacity)
				_events.RemoveRange(Capacity, _events.Count - Capacity);
		}

		return Entry;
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

	private static JwtSecurityToken? TryRead(string? Token)
	{
		if (string.IsNullOrEmpty(Token))
			return null;

		try
		{
			return new JwtSecurityTokenHandler().ReadJwtToken(Token);
		}
		catch (ArgumentException)
		{
			return null;
		}
	}

	private static DateTimeOffset? ReadSignedAt(JwtSecurityToken? Token)
	{
		var Claim = Token?.Claims.FirstOrDefault(Entry => Entry.Type == "enqueue_time")?.Value;

		return DateTimeOffset.TryParse(Claim, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var Parsed)
			? Parsed
			: null;
	}
}
