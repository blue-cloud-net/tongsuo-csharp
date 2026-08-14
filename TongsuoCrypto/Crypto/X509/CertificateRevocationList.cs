using TongsuoCrypto.Core.Crypto;
using TongsuoCrypto.Core.X509;
using TongsuoCrypto.Crypto.Asymmetric;

namespace TongsuoCrypto.Crypto.X509;

/// <summary>
/// X.509 证书吊销列表（CRL）高层 API，支持 PEM/DER 导入导出和吊销状态查询。
/// </summary>
public sealed class CertificateRevocationList : IDisposable
{
    private readonly X509Crl _crl;
    private bool _disposed;

    internal CertificateRevocationList(X509Crl crl) => _crl = crl;

    #region 静态工厂方法

    /// <summary>
    /// 从 PEM 字符串加载 CRL。
    /// </summary>
    public static CertificateRevocationList LoadFromPem(string pem) => new(X509Crl.FromPem(pem));

    /// <summary>
    /// 从 DER 字节加载 CRL。
    /// </summary>
    public static CertificateRevocationList LoadFromDer(ReadOnlySpan<byte> der) => new(X509Crl.FromDer(der));

    #endregion

    #region 属性

    /// <summary>CRL 颁发者名（单行格式）</summary>
    public string Issuer => _crl.IssuerName.ToOneLine();

    #endregion

    #region 导出

    /// <summary>导出 CRL 为 PEM 字符串。</summary>
    public string ToPem() => _crl.ToPem();

    /// <summary>导出 CRL 为 DER 字节。</summary>
    public byte[] ToDer() => _crl.ToDer();

    #endregion

    #region 验证 / 吊销查询

    /// <summary>
    /// 验证 CRL 签名是否由指定 SM2 密钥签发。
    /// </summary>
    public bool Verify(Sm2Key issuerKey) => _crl.Verify(issuerKey.EvpPkey);

    /// <summary>
    /// 验证 CRL 签名是否由指定 RSA 密钥签发。
    /// </summary>
    public bool Verify(RsaKey issuerKey) => _crl.Verify(issuerKey.EvpPkey);

    /// <summary>
    /// 验证 CRL 签名是否由指定 EC 密钥签发。
    /// </summary>
    public bool Verify(EcKey issuerKey) => _crl.Verify(issuerKey.EvpPkey);

    /// <summary>
    /// 检查指定证书是否在本 CRL 中被吊销。
    /// </summary>
    /// <param name="cert">待检查的证书</param>
    /// <returns>证书被吊销返回 true，未被吊销返回 false</returns>
    public bool IsRevoked(Certificate cert) => _crl.IsCertRevoked(cert.CoreCert);

    #endregion

    public void Dispose()
    {
        if (!_disposed)
        {
            _crl.Dispose();
            _disposed = true;
        }
    }
}
