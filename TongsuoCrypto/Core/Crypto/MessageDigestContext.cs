namespace TongsuoCrypto.Core.Crypto;

public class MessageDigestContext : BaseWapper
{
    private readonly MessageDigest _md;

    public MessageDigestContext(MessageDigest md)
        : base(TongsuoCryptoNative.EVP_MD_CTX_new(), true)
    {
        _md = md;
        // TongsuoCryptoNative.EVP_MD_CTX_reset(this.Handle);
    }

    /// <summary>
    /// Gets the message digest used by this context
    /// </summary>
    public MessageDigest MessageDigest => _md;

    /// <summary>
    /// Calls EVP_DigestInit_ex()
    /// </summary>
    public void Init()
    {
        var code = TongsuoCryptoNative.EVP_DigestInit_ex(this.Handle, _md.Handle, IntPtr.Zero);
        if (code <= 0)
        {
            throw new OpenSSLCryptoException("EVP_DigestInit_ex failed.", code);
        }
    }

    /// <summary>
    /// Calls EVP_DigestUpdate()
    /// </summary>
    /// <param name="msg">Message data to update</param>
    /// <exception cref="ArgumentNullException">Thrown when msg is null</exception>
    /// <exception cref="OpenSSLCryptoException">Thrown when EVP_DigestUpdate fails</exception>
    public void Update(ReadOnlySpan<byte> msg)
    {
        var code = TongsuoCryptoNative.EVP_DigestUpdate(this.Handle, msg, (uint)msg.Length);
        if (code <= 0)
        {
            throw new OpenSSLCryptoException("EVP_DigestUpdate failed.", code);
        }
    }

    /// <summary>
    /// Calls EVP_DigestFinal_ex()
    /// </summary>
    /// <returns>The computed digest hash</returns>
    /// <exception cref="OpenSSLCryptoException">Thrown when EVP_DigestFinal_ex fails</exception>
    public byte[] DoFinal()
    {
        var digest = new byte[_md.Size];
        var len = (uint)digest.Length;

        var code = TongsuoCryptoNative.EVP_DigestFinal_ex(this.Handle, digest, ref len);
        if (code <= 0)
        {
            throw new OpenSSLCryptoException("EVP_DigestFinal_ex failed.", code);
        }

        // Resize array if the actual length is different
        if (len != digest.Length)
        {
            Array.Resize(ref digest, (int)len);
        }

        return digest;
    }
    
    public void Reset()
    {
        var code = TongsuoCryptoNative.EVP_MD_CTX_reset(this.Handle);
        if (code <= 0)
        {
            throw new OpenSSLCryptoException("EVP_MD_CTX_reset failed.", code);
        }
    }
    
    protected override void OnDispose()
    {
        TongsuoCryptoNative.EVP_MD_CTX_free(this.Handle);
    }
}