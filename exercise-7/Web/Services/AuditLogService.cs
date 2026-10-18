using System.Globalization;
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
	/// <summary>Replay window the Reports Service allows between the signed time and the broker's time.</summary>
	public const int SkewWindowSeconds = 30;

	/// <summary>Upper bound for one call to a service, so a stopped service shows up as such within seconds.</summary>
	private static readonly TimeSpan CallTimeout = TimeSpan.FromSeconds(6);

	private static readonly Dictionary<string, string> ReasonLabels = new()
	{
		["EnqueueTimeMismatch"]           = "Replay detected",
		["TokenExpiredAtEnqueueTime"]     = "Token expired before sending",
		["TokenNotYetValidAtEnqueueTime"] = "Token not yet valid when sent",
		["InvalidOboToken"]               = "Token rejected by wall-clock validation",
		["MaxDeliveryCountExceeded"]      = "Processing failed repeatedly"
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

		ReportsStatusDto? Status = null;
		ReportEntryDto[] Entries = [];
		DeadLetterDto[] DeadLetters = [];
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

		var Pipeline = new PipelineState
		{
			Reachable        = Status is not null,
			Paused           = Status?.Paused ?? false,
			ValidateLifetime = Status?.ValidateLifetime ?? true,
			QueueName        = Status?.QueueName,
			QueueError       = Status is not null ? QueueError : null,
			Url              = ReportsUrl()
		};

		var Accepted = Entries.GroupBy(Entry => Entry.MessageId).ToDictionary(Group => Group.Key, Group => Group.Last());
		var Rejected = DeadLetters.GroupBy(Letter => Letter.MessageId).ToDictionary(Group => Group.Key, Group => Group.Last());

		List<AuditRow> Rows = [];

		foreach (var Event in Events)
		{
			Accepted.TryGetValue(Event.MessageId, out var Entry);
			Rejected.TryGetValue(Event.MessageId, out var Letter);
			Rows.Add(BuildRow(Event, Entry, Letter, Pipeline));
		}

		return new AuditLogSnapshot { Pipeline = Pipeline, Rows = Rows };
	}

	public async Task<PublishedEventDto> ResendAsync(ClaimsPrincipal Caller, string Id, CancellationToken Cancel)
	{
		UseCallerToken(Caller);

		using var Response = await Orders.ResendAsync(Id, Cancel);
		Response.EnsureSuccessStatusCode();

		return (await Response.Content.ReadFromJsonAsync<PublishedEventDto>(Cancel))!;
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

		var Token = Tokens.GetOrCreateToken(new DemoUser(Username, string.Empty, Roles.AsReadOnly()));
		Orders.SetToken(Token.AccessToken);
	}

	private string ReportsUrl() =>
		(Config["services:reportsservice:https:0"] ?? Config["services:reportsservice:http:0"] ?? "https+http://reportsservice")
			.TrimEnd('/');

	private static AuditRow BuildRow(PublishedEventDto Event, ReportEntryDto? Entry, DeadLetterDto? Letter, PipelineState Pipeline)
	{
		var IsResend = Event.Kind == "resend";
		var IsTest   = Event.Kind.StartsWith("test:", StringComparison.Ordinal);

		DateTimeOffset? SignedAt = DateTimeOffset.TryParse(
			Event.EnqueueTimeClaim, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var Parsed)
			? Parsed
			: null;

		int? ResendAfter = IsResend && Event.OriginalPublishedAt is { } Original
			? (int)Math.Round((Event.PublishedAt - Original).TotalSeconds)
			: null;

		string State;
		string StatusText;
		string? Reason = null;
		string? Description = null;
		string? Note = null;
		int? LateBy = null;

		if (Entry is not null)
		{
			var Late = (Entry.ProcessedAt.UtcDateTime - Entry.TokenValidTo.ToUniversalTime()).TotalSeconds;

			if (Late > 0)
			{
				State  = "late";
				LateBy = (int)Math.Round(Late);
				StatusText = $"Verified · delivered {FormatDelay(LateBy.Value)} after the token expired";
			}
			else
			{
				State      = "verified";
				StatusText = "Verified";
			}

			if (IsResend)
			{
				Note = ResendAfter is { } After && After > SkewWindowSeconds
					? "a replayed token was accepted"
					: "resent within the 30-second skew window";
			}
			else if (IsTest)
			{
				Note = "an invalid token was accepted";
			}
		}
		else if (Letter is not null)
		{
			State       = "rejected";
			Reason      = Letter.Reason;
			Description = Letter.Description;
			StatusText  = Reason is not null && ReasonLabels.TryGetValue(Reason, out var Friendly)
				? $"Rejected · {Friendly} ({Reason})"
				: Reason is null ? "Rejected" : $"Rejected · {Reason}";

			Note = Reason switch
			{
				"InvalidOboToken"          => "the token had expired by the time the message was processed; this is the check TODO 2 turns off",
				"MaxDeliveryCountExceeded" when SignedAt is null
				                           => "the Reports Service threw on the missing enqueue_time claim and the broker gave up after repeated deliveries — see TODO 1",
				_ => null
			};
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
			Note       = Pipeline.Paused ? "waiting — the pipeline is paused (maintenance mode)" : null;
		}

		return new AuditRow
		{
			MessageId          = Event.MessageId,
			PublishedAt        = Event.PublishedAt,
			Actor              = Event.Actor,
			Kind               = Event.Kind,
			Label              = LabelFor(Event),
			SignedAt           = SignedAt,
			TokenValidFrom     = Event.TokenValidFrom,
			TokenValidTo       = Event.TokenValidTo,
			State              = State,
			StatusText         = StatusText,
			Reason             = Reason,
			Description        = Description,
			Note               = Note,
			LateBySeconds      = LateBy,
			ResendOf           = Event.ResendOf,
			ResendAfterSeconds = ResendAfter
		};
	}

	private static string LabelFor(PublishedEventDto Event) => Event.Kind switch
	{
		"orders"          => $"Viewed {Event.OrderCount} order{(Event.OrderCount == 1 ? "" : "s")}",
		"resend"          => $"Resend of {ShortId(Event.ResendOf)}",
		"test:staleToken" => "Test: stale token",
		"test:clockAhead" => "Test: clock ahead",
		_                 => Event.Kind
	};

	public static string ShortId(string? MessageId) =>
		string.IsNullOrEmpty(MessageId) ? "?" : MessageId[..Math.Min(8, MessageId.Length)];

	public static string FormatDelay(int Seconds) =>
		Seconds >= 60 ? $"{Seconds / 60}m{Seconds % 60:00}s" : $"{Seconds}s";
}

public sealed record class AuditLogSnapshot
{
	public required PipelineState Pipeline { get; init; }
	public required IReadOnlyList<AuditRow> Rows { get; init; }
}

/// <summary>What the Reports Service says about itself, or that it said nothing.</summary>
public sealed record class PipelineState
{
	public required bool Reachable { get; init; }
	public required bool Paused { get; init; }
	public required bool ValidateLifetime { get; init; }
	public string? QueueName { get; init; }

	/// <summary>Set when the service is up but could not peek the dead-letter queue.</summary>
	public string? QueueError { get; init; }

	public required string Url { get; init; }
}

/// <summary>One published event with its delivery outcome.</summary>
public sealed record class AuditRow
{
	public required string MessageId { get; init; }
	public required DateTimeOffset PublishedAt { get; init; }
	public required string Actor { get; init; }

	/// <summary>Avatar bubble for <see cref="Actor"/>, so the page matches the Orders table.</summary>
	public string ActorInitials => ViewHelpers.Initials(Actor);

	public int ActorHue => ViewHelpers.AvatarHue(Actor);

	/// <summary><c>orders</c>, <c>resend</c>, <c>test:staleToken</c> or <c>test:clockAhead</c>.</summary>
	public required string Kind { get; init; }

	public required string Label { get; init; }

	/// <summary>The signed send time (<c>enqueue_time</c> claim); null while tokens carry none.</summary>
	public DateTimeOffset? SignedAt { get; init; }

	public DateTime? TokenValidFrom { get; init; }
	public required DateTime TokenValidTo { get; init; }

	/// <summary><c>pending</c>, <c>verified</c>, <c>late</c>, <c>rejected</c>, <c>unreachable</c> or <c>unknown</c>.</summary>
	public required string State { get; init; }

	public required string StatusText { get; init; }
	public string? Reason { get; init; }
	public string? Description { get; init; }
	public string? Note { get; init; }
	public int? LateBySeconds { get; init; }
	public string? ResendOf { get; init; }
	public int? ResendAfterSeconds { get; init; }
}
