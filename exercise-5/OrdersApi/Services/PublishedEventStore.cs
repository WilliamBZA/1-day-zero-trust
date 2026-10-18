using System.IdentityModel.Tokens.Jwt;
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

	/// <summary>The message subject, or <c>orders</c> when it has none: <c>resend</c>, <c>test:forgedUserToken</c>.</summary>
	public required string Kind { get; init; }

	public required string Actor { get; init; }
	public int? OrderCount { get; init; }
	public required DateTimeOffset PublishedAt { get; init; }
	public string? ContentType { get; init; }

	/// <summary>True when the body carries a user token that parses.</summary>
	public required bool HasUserToken { get; init; }

	/// <summary>The user token's <c>aud</c>: who the token was minted for.</summary>
	public string? TokenAudience { get; init; }

	/// <summary>The user token's <c>act</c> claim: the service acting on the user's behalf.</summary>
	public string? TokenActor { get; init; }

	public DateTime? TokenValidFrom { get; init; }
	public DateTime? TokenValidTo { get; init; }

	/// <summary>The JSON message body, token included. Never serialised to callers.</summary>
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
	/// Records a message on its way to the broker. Reads the user token out of the JSON body
	/// without depending on the <c>ReportsMessage</c> model. A body that is not JSON, or a
	/// token that does not parse, leaves those fields empty.
	/// </summary>
	public PublishedEvent Record(
		string? MessageId,
		string Kind,
		string Actor,
		string? ContentType,
		string Body,
		IDictionary<string, object> Properties)
	{
		var Fields = ReadFields(Body);
		var Token  = TryRead(Fields.UserToken);

		var Entry = new PublishedEvent
		{
			Id             = Guid.NewGuid().ToString("N"),
			MessageId      = MessageId,
			Kind           = Kind,
			Actor          = Actor,
			OrderCount     = Fields.OrderCount,
			PublishedAt    = DateTimeOffset.UtcNow,
			ContentType    = ContentType,
			HasUserToken   = Token is not null,
			TokenAudience  = Token?.Audiences.FirstOrDefault(),
			TokenActor     = Token?.Claims.FirstOrDefault(Claim => Claim.Type == "act")?.Value,
			TokenValidFrom = Token is null || Token.ValidFrom == DateTime.MinValue ? null : Token.ValidFrom,
			TokenValidTo   = Token is null || Token.ValidTo == DateTime.MinValue ? null : Token.ValidTo,
			Body           = Body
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

	/// <summary>The raw user token in a published body, or null when there is none.</summary>
	public static string? ReadUserToken(string Body) => ReadFields(Body).UserToken;

	private static (int? OrderCount, string? UserToken) ReadFields(string Body)
	{
		int? OrderCount = null;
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
					else if (Property.Name.Equals("OboToken", StringComparison.OrdinalIgnoreCase) && Property.Value.ValueKind == JsonValueKind.String)
						UserToken = Property.Value.GetString();
				}
			}
		}
		catch (JsonException)
		{
		}

		return (OrderCount, UserToken);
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
}
