using TongsuoCrypto.Core.Crypto;
using TongsuoCrypto.Core.X509;
using TongsuoCrypto.Crypto.Asymmetric;

namespace TongsuoCrypto.Crypto.X509;

/// <summary>
/// X.509 证书签名请求（CSR / PKCS#10）高层 API，支持 PEM/DER 导入导出及 CSR 生成。
/// </summary>
public sealed class CertificateRequest : IDisposable
{
    private readonly X509Req _req;
    private bool _disposed;

    internal CertificateRequest(X509Req req) => _req = req;

    internal IntPtr Handle => _req.Handle;

    #region 静态工厂方法

    /// <summary>
    /// 从 PEM 字符串加载 CSR。
    /// </summary>
    public static CertificateRequest LoadFromPem(string pem) => new(X509Req.FromPem(pem));

    /// <summary>
    /// 从 DER 字节加载 CSR。
    /// </summary>
    public static CertificateRequest LoadFromDer(ReadOnlySpan<byte> der) => new(X509Req.FromDer(der));

    /// <summary>
    /// 使用 SM2 私钥创建并签名 CSR（SM2withSM3）。
    /// </summary>
    /// <param name="subject">主体名构建器</param>
    /// <param name="key">SM2 密钥对</param>
    public static CertificateRequest Create(X509NameBuilder subject, Sm2Key key)
        => CreateInternal(subject, key.EvpPkey, MessageDigest.SM3);

    /// <summary>
    /// 使用 RSA 私钥创建并签名 CSR。
    /// </summary>
    public static CertificateRequest Create(X509NameBuilder subject, RsaKey key, MessageDigest? digest = null)
        => CreateInternal(subject, key.EvpPkey, digest ?? MessageDigest.SHA256);

    /// <summary>
    /// 使用 EC 私钥创建并签名 CSR（ECDSA）。
    /// </summary>
    public static CertificateRequest Create(X509NameBuilder subject, EcKey key, MessageDigest? digest = null)
        => CreateInternal(subject, key.EvpPkey, digest ?? MessageDigest.SHA256);

    private static CertificateRequest CreateInternal(X509NameBuilder subjectBuilder, EvpPkey key, MessageDigest digest)
    {
        var req = new X509Req();
        req.SetVersion(0); // CSR version=0

        using var name = subjectBuilder.Build();
        req.SetSubjectName(name);
        req.SetPublicKey(key);
        req.Sign(key, digest);

        return new CertificateRequest(req);
    }

    #endregion

    #region 属性

    /// <summary>CSR 主体名（单行格式）</summary>
    public string Subject => _req.SubjectName.ToOneLine();

    #endregion

    #region 导出

    /// <summary>导出 CSR 为 PEM 字符串。</summary>
    public string ToPem() => _req.ToPem();

    /// <summary>导出 CSR 为 DER 字节。</summary>
    public byte[] ToDer() => _req.ToDer();

    #endregion

    #region 验证

    /// <summary>
    /// 验证 CSR 自签名，确认请求完整性。
    /// </summary>
    /// <returns>签名有效返回 true</returns>
    public bool Verify()
    {
        using var pubKey = _req.GetPublicKey();
        return _req.Verify(pubKey);
    }

    #endregion

    #region CA 签发

    /// <summary>
    /// 由 SM2 CA 密钥对本 CSR 签发证书（SM2withSM3）。
    /// </summary>
    /// <param name="caCert">CA 证书</param>
    /// <param name="caKey">CA SM2 私钥</param>
    /// <param name="days">有效天数，默认 365</param>
    /// <param name="serial">序列号</param>
    /// <returns>签发的证书</returns>
    public Certificate IssueCertificate(Certificate caCert, Sm2Key caKey, int days = 365, long serial = 2)
        => IssueCertificateInternal(caCert, caKey.EvpPkey, MessageDigest.SM3, days, serial);

    /// <summary>
    /// 由 RSA CA 密钥对本 CSR 签发证书。
    /// </summary>
    public Certificate IssueCertificate(Certificate caCert, RsaKey caKey, int days = 365, long serial = 2, MessageDigest? digest = null)
        => IssueCertificateInternal(caCert, caKey.EvpPkey, digest ?? MessageDigest.SHA256, days, serial);

    /// <summary>
    /// 由 EC CA 密钥对本 CSR 签发证书。
    /// </summary>
    public Certificate IssueCertificate(Certificate caCert, EcKey caKey, int days = 365, long serial = 2, MessageDigest? digest = null)
        => IssueCertificateInternal(caCert, caKey.EvpPkey, digest ?? MessageDigest.SHA256, days, serial);

    private Certificate IssueCertificateInternal(Certificate caCert, EvpPkey caKey, MessageDigest digest, int days, long serial)
    {
        var cert = new X509Cert();
        cert.SetVersion(2); // V3
        cert.SetSerialNumber(serial);
        cert.SetNotBeforeNow();
        cert.SetNotAfterDays(days);

        using var subjectName = _req.SubjectName;
        cert.SetSubjectName(subjectName);

        // 通过 Core 层 API 获取 CA 证书主体名（借用，不持有所有权）
        cert.SetIssuerName(caCert.CoreCert.SubjectName);

        using var pubKey = _req.GetPublicKey();
        cert.SetPublicKey(pubKey);
        cert.Sign(caKey, digest);

        return new Certificate(cert);
    }

    #endregion

    public void Dispose()
    {
        if (!_disposed)
        {
            _req.Dispose();
            _disposed = true;
        }
    }
}
