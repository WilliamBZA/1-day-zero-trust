using System.Security.Claims;

namespace Web.Services;

/// <summary>
/// Joins what the Orders API published with what the Reports Service did with it,
/// by message id. Feeds the Audit log page and the Verify page, so both always
/// agree on what happened to an event.
/// </summary>
public sealed class AuditLogService(
	OrdersApiClient Orders,
	ReportsApiClient Reports,
	JwtTokenService Tokens,
	IConfiguration Config)
{
	/// <summary>Upper bound for one call to a service, so a stopped service shows up as such within seconds.</summary>
	private static readonly TimeSpan CallTimeout = TimeSpan.FromSeconds(6);

	private static readonly Dictionary<string, string> ReasonLabels = new()
	{
		["InvalidBody"]              = "Message body could not be read",
		["InvalidOboToken"]          = "User token not valid",
		["MaxDeliveryCountExceeded"] = "Processing failed repeatedly"
	};

	/// <summary>
	/// Reads the Orders API's outbox and the Reports Service's view of it. Throws
	/// an unreachable-service exception (see <see cref="ServiceFailure"/>) when the Orders API cannot answer; a
	/// Reports Service that cannot answer is reported in <see cref="PipelineState"/>.
	/// </summary>
	public async Task<AuditLogSnapshot> LoadAsync(ClaimsPrincipal Caller, CancellationToken Cancel)
	{
		UseCallerToken(Caller);

		PublishedEventDto[] Events;

		using (var OrdersLimit = CancellationTokenSource.CreateLinkedTokenSource(Cancel))
		{
			OrdersLimit.CancelAfter(CallTimeout);
			Events = await Orders.GetEventsAsync(OrdersLimit.Token);
		}

		using var Limit = CancellationTokenSource.CreateLinkedTokenSource(Cancel);
		Limit.CancelAfter(CallTimeout);

		// The service answering at all (status and entries come from its own memory) is
		// "reachable". The dead-letter peek goes to the broker and can fail on its own, for
		// instance with a wrong connection string; that is reported separately.
		var StatusTask      = Reports.GetStatusAsync(Limit.Token);
		var EntriesTask     = Reports.GetEntriesAsync(Limit.Token);
		var DeadLettersTask = Reports.GetDeadLettersAsync(Limit.Token);
		var ErrorsTask      = Reports.GetErrorsAsync(Limit.Token);

		ReportsStatusDto? Status = null;
		ReportEntryDto[] Entries = [];
		DeadLetterDto[] DeadLetters = [];
		ProcessingErrorDto[] Errors = [];
		string? QueueError = null;

		try
		{
			Status = await StatusTask;
		}
		catch (Exception Error) when (!Cancel.IsCancellationRequested && ServiceFailure.IsUnreachable(Error))
		{
		}

		try
		{
			Entries = await EntriesTask;
		}
		catch (Exception Error) when (!Cancel.IsCancellationRequested && ServiceFailure.IsUnreachable(Error))
		{
			Status = null;
		}

		try
		{
			DeadLetters = await DeadLettersTask;
		}
		catch (Exception Error) when (!Cancel.IsCancellationRequested && ServiceFailure.IsUnreachable(Error))
		{
			QueueError = Error is OperationCanceledException
				? $"the broker did not answer within {CallTimeout.TotalSeconds:0} seconds"
				: Error.Message;
		}

		try
		{
			Errors = await ErrorsTask;
		}
		catch (Exception Error) when (!Cancel.IsCancellationRequested && ServiceFailure.IsUnreachable(Error))
		{
		}

		var Pipeline = new PipelineState
		{
			Reachable  = Status is not null,
			Paused     = Status?.Paused ?? false,
			QueueName  = Status?.QueueName,
			QueueError = Status is not null ? QueueError : null,
			Url        = ReportsUrl()
		};

		var Accepted = Entries
			.Where(Entry => !string.IsNullOrEmpty(Entry.MessageId))
			.GroupBy(Entry => Entry.MessageId!)
			.ToDictionary(Group => Group.Key, Group => Group.Last());

		var Rejected = DeadLetters
			.Where(Letter => !string.IsNullOrEmpty(Letter.MessageId))
			.GroupBy(Letter => Letter.MessageId!)
			.ToDictionary(Group => Group.Key, Group => Group.Last());

		List<AuditRow> Rows = [];

		foreach (var Event in Events)
		{
			ReportEntryDto? Entry = null;
			DeadLetterDto? Letter = null;

			if (!string.IsNullOrEmpty(Event.MessageId))
			{
				Accepted.TryGetValue(Event.MessageId, out Entry);
				Rejected.TryGetValue(Event.MessageId, out Letter);
			}

			Rows.Add(BuildRow(Event, Entry, Letter, Pipeline, Errors));
		}

		return new AuditLogSnapshot { Pipeline = Pipeline, Rows = Rows, Errors = Errors };
	}

	public async Task<PublishedEventDto> ResendAsync(ClaimsPrincipal Caller, string Id, CancellationToken Cancel)
	{
		UseCallerToken(Caller);

		using var Response = await Orders.ResendAsync(Id, Cancel);
		Response.EnsureSuccessStatusCode();

		return (await Response.Content.ReadFromJsonAsync<PublishedEventDto>(Cancel))!;
	}

	/// <summary>Asks the Orders API whether it would accept the user token a published message carries.</summary>
	public async Task<TryTokenDto> TryTokenAsync(ClaimsPrincipal Caller, string Id, CancellationToken Cancel)
	{
		UseCallerToken(Caller);

		using var Response = await Orders.TryTokenAsync(Id, Cancel);
		Response.EnsureSuccessStatusCode();

		return (await Response.Content.ReadFromJsonAsync<TryTokenDto>(Cancel))!;
	}

	public async Task<PublishedEventDto> SendTestEventAsync(ClaimsPrincipal Caller, string TestCase, CancellationToken Cancel)
	{
		UseCallerToken(Caller);

		using var Response = await Orders.SendTestEventAsync(TestCase, Cancel);
		Response.EnsureSuccessStatusCode();

		return (await Response.Content.ReadFromJsonAsync<PublishedEventDto>(Cancel))!;
	}

	public async Task<ReportsStatusDto?> SetProcessingAsync(bool Paused, CancellationToken Cancel)
	{
		using var Limit = CancellationTokenSource.CreateLinkedTokenSource(Cancel);
		Limit.CancelAfter(CallTimeout);

		return await Reports.SetProcessingAsync(Paused, Limit.Token);
	}

	/// <summary>
	/// The Orders API wants the signed-in user's own JWT, exactly like the Orders page sends.
	/// </summary>
	private void UseCallerToken(ClaimsPrincipal Caller)
	{
		var Username = Caller.Identity!.Name!;
		var Roles    = Caller.Claims
			.Where(Claim => Claim.Type == ClaimTypes.Role)
			.Select(Claim => Claim.Value)
			.ToList();

		var Token = Tokens.CreateToken(new DemoUser(Username, string.Empty, Roles.AsReadOnly()));
		Orders.SetToken(Token.AccessToken);
	}

	private string ReportsUrl() =>
		(Config["services:reportsservice:https:0"] ?? Config["services:reportsservice:http:0"] ?? "https+http://reportsservice")
			.TrimEnd('/');

	private static AuditRow BuildRow(
		PublishedEventDto Event,
		ReportEntryDto? Entry,
		DeadLetterDto? Letter,
		PipelineState Pipeline,
		ProcessingErrorDto[] Errors)
	{
		var IsTest = Event.Kind.StartsWith("test:", StringComparison.Ordinal);
		var HasId  = !string.IsNullOrEmpty(Event.MessageId);

		int? ResendAfter = Event.Kind == "resend" && Event.OriginalPublishedAt is { } Original
			? (int)Math.Round((Event.PublishedAt - Original).TotalSeconds)
			: null;

		// The newest exception the Reports Service raised since this event was published:
		// the processor raises one per failed delivery, so it is this message's reason.
		var Failure = Errors
			.Where(Error => Error.At >= Event.PublishedAt.AddSeconds(-1))
			.OrderByDescending(Error => Error.At)
			.FirstOrDefault();

		string State;
		string StatusText;
		string? Reason = null;
		string? Description = null;
		string? Note = null;

		if (!HasId)
		{
			// Without an id nothing the Reports Service says can be matched to this event.
			State      = "unknown";
			StatusText = "No message id";
			Note       = "the message was published without a message id, so no verdict can be matched to this row";
		}
		else if (Entry is not null)
		{
			State      = "verified";
			StatusText = "Verified";
			Note       = IsTest ? "a message with a forged user token was accepted" : null;
		}
		else if (Letter is not null)
		{
			State       = "rejected";
			Reason      = Letter.Reason;
			Description = Letter.Description;
			StatusText  = Reason is not null && ReasonLabels.TryGetValue(Reason, out var Friendly)
				? $"Rejected · {Friendly} ({Reason})"
				: Reason is null ? "Rejected" : $"Rejected · {Reason}";

			Note = Reason == "MaxDeliveryCountExceeded" ? FailureNote(Failure) : null;
		}
		else if (!Pipeline.Reachable)
		{
			State      = "unreachable";
			StatusText = "Reports Service not reachable";
		}
		else if (Pipeline.QueueError is not null)
		{
			// The service is up but the dead-letter queue cannot be read, so a rejection
			// would be invisible: say so rather than showing Pending forever.
			State      = "unknown";
			StatusText = "Outcome unavailable";
			Note       = "the Reports Service could not read the dead-letter queue (see the notice above)";
		}
		else
		{
			State      = "pending";
			StatusText = "Pending";
			Note       = Pipeline.Paused
				? "waiting — the pipeline is paused (maintenance mode)"
				: Failure is not null ? $"the Reports Service is retrying this message ({Failure.Type})" : null;
		}

		return new AuditRow
		{
			Id                 = Event.Id,
			MessageId          = Event.MessageId,
			PublishedAt        = Event.PublishedAt,
			Actor              = Event.Actor,
			Kind               = Event.Kind,
			Label              = LabelFor(Event),
			Token              = new TokenInfo
			{
				Present  = Event.HasUserToken,
				Audience = Event.TokenAudience,
				Actor    = Event.TokenActor,
				ValidTo  = Event.TokenValidTo
			},
			State              = State,
			StatusText         = StatusText,
			Reason             = Reason,
			Description        = Description,
			Note               = Note,
			ResendOf           = Event.ResendOf,
			ResendAfterSeconds = ResendAfter,
			CanResend          = HasId,
			CanTry             = Event.HasUserToken
		};
	}

	/// <summary>Says what the Reports Service threw while the broker kept redelivering a message.</summary>
	private static string? FailureNote(ProcessingErrorDto? Failure) => Failure?.Type switch
	{
		null                      => null,
		"NotImplementedException" => "the Reports Service threw NotImplementedException — TODO 3",
		_                         => $"the Reports Service threw {Failure.Type}: {Failure.Message}"
	};

	private static string LabelFor(PublishedEventDto Event) => Event.Kind switch
	{
		"orders"                 => $"Viewed {Event.OrderCount ?? 0} order{(Event.OrderCount == 1 ? "" : "s")}",
		"resend"                 => $"Resend of {ShortId(Event.ResendOf)}",
		"test:forgedUserToken"   => "Test: forged user token",
		_                        => Event.Kind
	};

	public static string ShortId(string? MessageId) =>
		string.IsNullOrEmpty(MessageId) ? "?" : MessageId[..Math.Min(8, MessageId.Length)];
}

public sealed record class AuditLogSnapshot
{
	public required PipelineState Pipeline { get; init; }
	public required IReadOnlyList<AuditRow> Rows { get; init; }
	public required IReadOnlyList<ProcessingErrorDto> Errors { get; init; }
}

/// <summary>What the Reports Service says about itself, or that it said nothing.</summary>
public sealed record class PipelineState
{
	public required bool Reachable { get; init; }
	public required bool Paused { get; init; }
	public string? QueueName { get; init; }

	/// <summary>Set when the service is up but could not peek the dead-letter queue.</summary>
	public string? QueueError { get; init; }

	public required string Url { get; init; }
}

/// <summary>The user token the published body carries, as far as it can be read without validating it.</summary>
public sealed record class TokenInfo
{
	public required bool Present { get; init; }
	public string? Audience { get; init; }
	public string? Actor { get; init; }
	public DateTime? ValidTo { get; init; }
}

/// <summary>One published event with its delivery outcome.</summary>
public sealed record class AuditRow
{
	/// <summary>Identifies the event for Resend and Try; the message id may be missing.</summary>
	public required string Id { get; init; }

	public string? MessageId { get; init; }
	public required DateTimeOffset PublishedAt { get; init; }
	public required string Actor { get; init; }

	/// <summary>Avatar bubble for <see cref="Actor"/>, so the page matches the Orders table.</summary>
	public string ActorInitials => ViewHelpers.Initials(Actor);

	public int ActorHue => ViewHelpers.AvatarHue(Actor);

	/// <summary><c>orders</c>, <c>resend</c> or <c>test:forgedUserToken</c>.</summary>
	public required string Kind { get; init; }

	public required string Label { get; init; }
	public required TokenInfo Token { get; init; }

	/// <summary><c>pending</c>, <c>verified</c>, <c>rejected</c>, <c>unreachable</c> or <c>unknown</c>.</summary>
	public required string State { get; init; }

	public required string StatusText { get; init; }
	public string? Reason { get; init; }
	public string? Description { get; init; }
	public string? Note { get; init; }
	public string? ResendOf { get; init; }
	public int? ResendAfterSeconds { get; init; }

	/// <summary>False for an event without a message id: it cannot be matched, so it cannot be resent.</summary>
	public required bool CanResend { get; init; }

	/// <summary>True when the body carries a user token the Orders API can be asked to try.</summary>
	public required bool CanTry { get; init; }
}
