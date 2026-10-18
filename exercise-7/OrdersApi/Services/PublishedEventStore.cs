using System.IdentityModel.Tokens.Jwt;
using System.Text.Json;
using System.Text.Json.Serialization;
using OrdersApi.Models;

namespace OrdersApi.Services;

/// <summary>
/// One message this API put on the bus. Kept so the Audit log can follow it to
/// the Reports Service's verdict by message id.
/// </summary>
public sealed record class PublishedEvent
{
	public required string MessageId { get; init; }

	/// <summary><c>orders</c>, <c>resend</c>, <c>test:staleToken</c> or <c>test:clockAhead</c>.</summary>
	public required string Kind { get; init; }

	public required string Actor { get; init; }
	public required int OrderCount { get; init; }
	public required DateTimeOffset PublishedAt { get; init; }

	/// <summary>The signed send time inside the token; null while the token carries none.</summary>
	public string? EnqueueTimeClaim { get; init; }

	/// <summary>Null when the token has no <c>nbf</c>.</summary>
	public DateTime? TokenValidFrom { get; init; }

	public required DateTime TokenValidTo { get; init; }

	/// <summary>The JSON message body, OBO token included. Never serialised to callers.</summary>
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

	public PublishedEvent? Find(string MessageId)
	{
		lock (_gate)
		{
			return _events.FirstOrDefault(Entry => Entry.MessageId == MessageId);
		}
	}

	/// <summary>
	/// Records a message that was just published. The token window and the
	/// <c>enqueue_time</c> claim are read from the message's own OBO token.
	/// </summary>
	public PublishedEvent Record(
		string MessageId,
		string Kind,
		string Actor,
		string Body,
		string? ResendOf = null,
		DateTimeOffset? OriginalPublishedAt = null)
	{
		var Message = JsonSerializer.Deserialize<ReportsMessage>(Body)!;
		var Token   = new JwtSecurityTokenHandler().ReadJwtToken(Message.OboToken);

		var Entry = new PublishedEvent
		{
			MessageId           = MessageId,
			Kind                = Kind,
			Actor               = Actor,
			OrderCount          = Message.OrderCount,
			PublishedAt         = DateTimeOffset.UtcNow,
			EnqueueTimeClaim    = Token.Claims.FirstOrDefault(Claim => Claim.Type == "enqueue_time")?.Value,
			TokenValidFrom      = Token.ValidFrom == DateTime.MinValue ? null : Token.ValidFrom,
			TokenValidTo        = Token.ValidTo,
			Body                = Body,
			ResendOf            = ResendOf,
			OriginalPublishedAt = OriginalPublishedAt
		};

		lock (_gate)
		{
			_events.Insert(0, Entry);

			if (_events.Count > Capacity)
				_events.RemoveRange(Capacity, _events.Count - Capacity);
		}

		return Entry;
	}
}
