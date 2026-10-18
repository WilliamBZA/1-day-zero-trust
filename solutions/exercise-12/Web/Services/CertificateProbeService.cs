using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace Web.Services;

/// <summary>
/// The client certificate this Web app presents to the Orders API, and one-off probes that
/// present a different one: an impostor with the same subject and a new key, or the retired
/// <c>old-web-client.pfx</c>. A probe opens a connection of its own, so the Web app's
/// regular calls are untouched.
/// </summary>
public sealed class CertificateProbeService(IConfiguration Configuration)
{
	// The Orders API's https address when Aspire has not injected one.
	private const string FallbackAddress = "https://localhost:8302";

	private readonly Lazy<X509Certificate2> _presented = new(() =>
		X509CertificateLoader.LoadPkcs12FromFile(
			Configuration["Mtls:CertPath"] ?? "certs/web-client.pfx",
			Configuration["Mtls:CertPassword"] ?? "workshop"));

	/// <summary>The configured path of the certificate this app presents.</summary>
	public string PresentedPath => Configuration["Mtls:CertPath"] ?? "certs/web-client.pfx";

	public string PresentedSubject => _presented.Value.Subject;

	public string PresentedThumbprint => _presented.Value.Thumbprint;

	public DateTimeOffset PresentedExpires => new(_presented.Value.NotAfter);

	/// <summary>Where the retired certificate would be: next to the current one.</summary>
	public string RetiredPath =>
		System.IO.Path.Combine(System.IO.Path.GetDirectoryName(PresentedPath) ?? string.Empty, "old-web-client.pfx");

	public bool RetiredExists => File.Exists(RetiredPath);

	private string Password => Configuration["Mtls:CertPassword"] ?? "workshop";

	/// <summary>A self-signed certificate with this app's subject and a key of its own.</summary>
	public X509Certificate2 CreateImpostor()
	{
		using var Key = RSA.Create(2048);

		var Request = new CertificateRequest(PresentedSubject, Key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);

		using var SelfSigned = Request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));

		// A key that only exists in memory is refused by SChannel when it signs the TLS handshake.
		// Exporting to PFX and importing again gives it a store-backed key, the way the app's own
		// certificate is created at startup.
		var Pfx = SelfSigned.Export(X509ContentType.Pfx, Password);

		return X509CertificateLoader.LoadPkcs12(Pfx, Password);
	}

	/// <summary>The retired certificate; call only when <see cref="RetiredExists"/>.</summary>
	public X509Certificate2 LoadRetired() =>
		X509CertificateLoader.LoadPkcs12FromFile(RetiredPath, Password);

	/// <summary>
	/// Calls <c>GET /orders/me</c> with the user's token over a connection that presents
	/// <paramref name="Certificate"/>, and returns the status the Orders API answered.
	/// </summary>
	public async Task<int> ProbeAsync(X509Certificate2 Certificate, string RawToken, CancellationToken Cancel)
	{
		using var Handler = new HttpClientHandler();
		Handler.ClientCertificates.Add(Certificate);

		using var Client = new HttpClient(Handler)
		{
			BaseAddress = new Uri(Configuration["services:ordersapi:https:0"] ?? FallbackAddress),
			Timeout     = TimeSpan.FromSeconds(10)
		};

		using var Request = new HttpRequestMessage(HttpMethod.Get, "/orders/me");
		Request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", RawToken);

		using var Response = await Client.SendAsync(Request, Cancel);

		return (int)Response.StatusCode;
	}
}
