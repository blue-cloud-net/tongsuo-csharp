using System.Diagnostics;
using System.Text;

namespace TongsuoCrypto.Tests.Helpers;

/// <summary>
/// 铜锁（Tongsuo）openssl 命令行工具的封装，用于单元测试中与 C# 实现进行对比验证。
/// 通过调用 <see cref="OpenSslBinPath"/> 指定的可执行文件，以命令行方式执行加解密操作，
/// 将其结果作为参考实现与 TongsuoCrypto 的输出进行逐字节比对。
/// </summary>
/// <remarks>
/// 此类仅供测试使用，不应在生产代码中引用。
/// 默认使用 <c>/opt/tongsuo/bin/openssl</c>，可通过环境变量 <c>TONGSUO_OPENSSL_BIN</c> 覆盖。
/// </remarks>
public static class OpenSslCommandRunner
{
    /// <summary>
    /// openssl 可执行文件路径。
    /// 优先读取环境变量 <c>TONGSUO_OPENSSL_BIN</c>，默认为 <c>/opt/tongsuo/bin/openssl</c>。
    /// </summary>
    public static readonly string OpenSslBinPath =
        Environment.GetEnvironmentVariable("TONGSUO_OPENSSL_BIN")
        ?? "/opt/tongsuo/bin/openssl";

    /// <summary>
    /// 计算输入数据的 SM3 哈希值（调用 openssl dgst -sm3）。
    /// </summary>
    /// <param name="data">待哈希的原始数据</param>
    /// <returns>32 字节的 SM3 哈希值</returns>
    /// <exception cref="InvalidOperationException">openssl 命令执行失败时抛出</exception>
    public static byte[] HashSm3(byte[] data)
    {
        // openssl dgst -sm3 输出格式：SM3(stdin)= <hex>\n
        var output = RunWithStdin("dgst -sm3 -hex", data);
        var hex = ExtractHexFromDgstOutput(output, "SM3");
        return HexToBytes(hex);
    }

    /// <summary>
    /// 使用 SM4-ECB 模式加密数据（无填充）。
    /// </summary>
    /// <param name="key">SM4 密钥，必须为 16 字节</param>
    /// <param name="data">待加密的明文，长度必须为 16 字节的倍数</param>
    /// <returns>密文字节数组</returns>
    public static byte[] EncryptSm4Ecb(byte[] key, byte[] data)
        => RunCipherCommand("enc", "sm4-ecb", key, null, data, encrypt: true, noPad: true);

    /// <summary>
    /// 使用 SM4-ECB 模式解密数据（无填充）。
    /// </summary>
    /// <param name="key">SM4 密钥，必须为 16 字节</param>
    /// <param name="data">待解密的密文，长度必须为 16 字节的倍数</param>
    /// <returns>明文字节数组</returns>
    public static byte[] DecryptSm4Ecb(byte[] key, byte[] data)
        => RunCipherCommand("enc", "sm4-ecb", key, null, data, encrypt: false, noPad: true);

    /// <summary>
    /// 使用 SM4-CBC 模式加密数据（无填充）。
    /// </summary>
    /// <param name="key">SM4 密钥，必须为 16 字节</param>
    /// <param name="iv">初始化向量，必须为 16 字节</param>
    /// <param name="data">待加密的明文，长度必须为 16 字节的倍数</param>
    /// <returns>密文字节数组</returns>
    public static byte[] EncryptSm4Cbc(byte[] key, byte[] iv, byte[] data)
        => RunCipherCommand("enc", "sm4-cbc", key, iv, data, encrypt: true, noPad: true);

    /// <summary>
    /// 使用 SM4-CBC 模式解密数据（无填充）。
    /// </summary>
    /// <param name="key">SM4 密钥，必须为 16 字节</param>
    /// <param name="iv">初始化向量，必须为 16 字节</param>
    /// <param name="data">待解密的密文，长度必须为 16 字节的倍数</param>
    /// <returns>明文字节数组</returns>
    public static byte[] DecryptSm4Cbc(byte[] key, byte[] iv, byte[] data)
        => RunCipherCommand("enc", "sm4-cbc", key, iv, data, encrypt: false, noPad: true);

    /// <summary>
    /// 使用 SM4-CTR 模式加密数据（CTR 为流式，无需填充）。
    /// </summary>
    /// <param name="key">SM4 密钥，必须为 16 字节</param>
    /// <param name="iv">计数器初始值，必须为 16 字节</param>
    /// <param name="data">待加密的明文</param>
    /// <returns>密文字节数组，长度等于明文长度</returns>
    public static byte[] EncryptSm4Ctr(byte[] key, byte[] iv, byte[] data)
        => RunCipherCommand("enc", "sm4-ctr", key, iv, data, encrypt: true, noPad: true);

    /// <summary>
    /// 使用 AES-128-ECB 模式加密数据（无填充）。
    /// </summary>
    /// <param name="key">AES 密钥，必须为 16 字节</param>
    /// <param name="data">待加密的明文，长度必须为 16 字节的倍数</param>
    /// <returns>密文字节数组</returns>
    public static byte[] EncryptAes128Ecb(byte[] key, byte[] data)
        => RunCipherCommand("enc", "aes-128-ecb", key, null, data, encrypt: true, noPad: true);

    /// <summary>
    /// 使用 AES-128-ECB 模式解密数据（无填充）。
    /// </summary>
    /// <param name="key">AES 密钥，必须为 16 字节</param>
    /// <param name="data">待解密的密文，长度必须为 16 字节的倍数</param>
    /// <returns>明文字节数组</returns>
    public static byte[] DecryptAes128Ecb(byte[] key, byte[] data)
        => RunCipherCommand("enc", "aes-128-ecb", key, null, data, encrypt: false, noPad: true);

    /// <summary>
    /// 使用 AES-256-ECB 模式加密数据（无填充）。
    /// </summary>
    /// <param name="key">AES 密钥，必须为 32 字节</param>
    /// <param name="data">待加密的明文，长度必须为 16 字节的倍数</param>
    /// <returns>密文字节数组</returns>
    public static byte[] EncryptAes256Ecb(byte[] key, byte[] data)
        => RunCipherCommand("enc", "aes-256-ecb", key, null, data, encrypt: true, noPad: true);

    /// <summary>
    /// 使用 AES-128-CBC 模式加密数据（无填充）。
    /// </summary>
    /// <param name="key">AES 密钥，必须为 16 字节</param>
    /// <param name="iv">初始化向量，必须为 16 字节</param>
    /// <param name="data">待加密的明文，长度必须为 16 字节的倍数</param>
    /// <returns>密文字节数组</returns>
    public static byte[] EncryptAes128Cbc(byte[] key, byte[] iv, byte[] data)
        => RunCipherCommand("enc", "aes-128-cbc", key, iv, data, encrypt: true, noPad: true);

    /// <summary>
    /// 使用 AES-256-CBC 模式加密数据（无填充）。
    /// </summary>
    /// <param name="key">AES 密钥，必须为 32 字节</param>
    /// <param name="iv">初始化向量，必须为 16 字节</param>
    /// <param name="data">待加密的明文，长度必须为 16 字节的倍数</param>
    /// <returns>密文字节数组</returns>
    public static byte[] EncryptAes256Cbc(byte[] key, byte[] iv, byte[] data)
        => RunCipherCommand("enc", "aes-256-cbc", key, iv, data, encrypt: true, noPad: true);

    /// <summary>
    /// 使用 AES-128-CBC 模式解密数据（无填充）。
    /// </summary>
    /// <param name="key">AES 密钥，必须为 16 字节</param>
    /// <param name="iv">初始化向量，必须为 16 字节</param>
    /// <param name="data">待解密的密文，长度必须为 16 字节的倍数</param>
    /// <returns>明文字节数组</returns>
    public static byte[] DecryptAes128Cbc(byte[] key, byte[] iv, byte[] data)
        => RunCipherCommand("enc", "aes-128-cbc", key, iv, data, encrypt: false, noPad: true);

    /// <summary>
    /// 使用 AES-256-CBC 模式解密数据（无填充）。
    /// </summary>
    /// <param name="key">AES 密钥，必须为 32 字节</param>
    /// <param name="iv">初始化向量，必须为 16 字节</param>
    /// <param name="data">待解密的密文，长度必须为 16 字节的倍数</param>
    /// <returns>明文字节数组</returns>
    public static byte[] DecryptAes256Cbc(byte[] key, byte[] iv, byte[] data)
        => RunCipherCommand("enc", "aes-256-cbc", key, iv, data, encrypt: false, noPad: true);

    /// <summary>
    /// 使用 AES-128-CTR 模式加密数据（流式，无需填充）。
    /// </summary>
    /// <param name="key">AES 密钥，必须为 16 字节</param>
    /// <param name="iv">计数器初始值，必须为 16 字节</param>
    /// <param name="data">待加密的明文</param>
    /// <returns>密文字节数组，长度等于明文长度</returns>
    public static byte[] EncryptAes128Ctr(byte[] key, byte[] iv, byte[] data)
        => RunCipherCommand("enc", "aes-128-ctr", key, iv, data, encrypt: true, noPad: true);

    /// <summary>
    /// 使用 AES-256-CTR 模式加密数据（流式，无需填充）。
    /// </summary>
    /// <param name="key">AES 密钥，必须为 32 字节</param>
    /// <param name="iv">计数器初始值，必须为 16 字节</param>
    /// <param name="data">待加密的明文</param>
    /// <returns>密文字节数组，长度等于明文长度</returns>
    public static byte[] EncryptAes256Ctr(byte[] key, byte[] iv, byte[] data)
        => RunCipherCommand("enc", "aes-256-ctr", key, iv, data, encrypt: true, noPad: true);

    // -------------------------------------------------------------------------
    // EC 签名 / 验签（ECDSA + SHA-256）
    // -------------------------------------------------------------------------

    /// <summary>
    /// 使用 EC 私钥对数据进行签名（SHA256withECDSA）。
    /// </summary>
    /// <param name="privateKeyPem">EC 私钥 PEM 字符串（PKCS#8 格式）</param>
    /// <param name="data">待签名数据（通过 stdin 传入）</param>
    /// <returns>DER 编码的 ECDSA 签名字节数组</returns>
    public static byte[] SignEcdsa(string privateKeyPem, byte[] data)
    {
        var tmpDir  = Path.Combine(Path.GetTempPath(), $"tongsuo_ec_sign_{Guid.NewGuid():N}");
        Directory.CreateDirectory(tmpDir);
        var keyPath = Path.Combine(tmpDir, "privkey.pem");
        try
        {
            File.WriteAllText(keyPath, privateKeyPem);
            return RunWithStdin($"dgst -sha256 -sign {keyPath}", data);
        }
        finally
        {
            try { Directory.Delete(tmpDir, recursive: true); } catch { /* best-effort */ }
        }
    }

    /// <summary>
    /// 使用 EC 公钥验证 ECDSA 签名（SHA256withECDSA）。
    /// </summary>
    /// <param name="publicKeyPem">EC 公钥 PEM 字符串（SubjectPublicKeyInfo 格式）</param>
    /// <param name="data">原始数据（通过 stdin 传入）</param>
    /// <param name="signature">DER 编码的 ECDSA 签名</param>
    /// <returns>签名有效返回 true，无效返回 false</returns>
    public static bool VerifyEcdsa(string publicKeyPem, byte[] data, byte[] signature)
    {
        var tmpDir  = Path.Combine(Path.GetTempPath(), $"tongsuo_ec_verify_{Guid.NewGuid():N}");
        Directory.CreateDirectory(tmpDir);
        var keyPath = Path.Combine(tmpDir, "pubkey.pem");
        var sigPath = Path.Combine(tmpDir, "sig.der");
        try
        {
            File.WriteAllText(keyPath, publicKeyPem);
            File.WriteAllBytes(sigPath, signature);
            try
            {
                RunWithStdin($"dgst -sha256 -verify {keyPath} -signature {sigPath}", data);
                return true;
            }
            catch (InvalidOperationException)
            {
                return false;
            }
        }
        finally
        {
            try { Directory.Delete(tmpDir, recursive: true); } catch { /* best-effort */ }
        }
    }

    // -------------------------------------------------------------------------
    // RSA 签名 / 验签 / 加密 / 解密
    // -------------------------------------------------------------------------

    /// <summary>
    /// 使用 RSA 私钥对数据进行签名（SHA256withRSA）。
    /// </summary>
    /// <param name="privateKeyPem">RSA 私钥 PEM 字符串（PKCS#8 格式）</param>
    /// <param name="data">待签名数据（通过 stdin 传入）</param>
    /// <returns>RSA 签名字节数组</returns>
    public static byte[] SignRsa(string privateKeyPem, byte[] data)
    {
        var tmpDir  = Path.Combine(Path.GetTempPath(), $"tongsuo_rsa_sign_{Guid.NewGuid():N}");
        Directory.CreateDirectory(tmpDir);
        var keyPath = Path.Combine(tmpDir, "privkey.pem");
        try
        {
            File.WriteAllText(keyPath, privateKeyPem);
            return RunWithStdin($"dgst -sha256 -sign {keyPath}", data);
        }
        finally
        {
            try { Directory.Delete(tmpDir, recursive: true); } catch { /* best-effort */ }
        }
    }

    /// <summary>
    /// 使用 RSA 公钥验证签名（SHA256withRSA）。
    /// </summary>
    /// <param name="publicKeyPem">RSA 公钥 PEM 字符串（SubjectPublicKeyInfo 格式）</param>
    /// <param name="data">原始数据（通过 stdin 传入）</param>
    /// <param name="signature">RSA 签名字节数组</param>
    /// <returns>签名有效返回 true，无效返回 false</returns>
    public static bool VerifyRsa(string publicKeyPem, byte[] data, byte[] signature)
    {
        var tmpDir  = Path.Combine(Path.GetTempPath(), $"tongsuo_rsa_verify_{Guid.NewGuid():N}");
        Directory.CreateDirectory(tmpDir);
        var keyPath = Path.Combine(tmpDir, "pubkey.pem");
        var sigPath = Path.Combine(tmpDir, "sig.der");
        try
        {
            File.WriteAllText(keyPath, publicKeyPem);
            File.WriteAllBytes(sigPath, signature);
            try
            {
                RunWithStdin($"dgst -sha256 -verify {keyPath} -signature {sigPath}", data);
                return true;
            }
            catch (InvalidOperationException)
            {
                return false;
            }
        }
        finally
        {
            try { Directory.Delete(tmpDir, recursive: true); } catch { /* best-effort */ }
        }
    }

    /// <summary>
    /// 使用 RSA 公钥加密数据（OAEP + SHA-1，与 <c>RsaKey.Encrypt</c> 一致）。
    /// </summary>
    /// <param name="publicKeyPem">RSA 公钥 PEM 字符串（SubjectPublicKeyInfo 格式）</param>
    /// <param name="data">待加密的明文（通过 stdin 传入）</param>
    /// <returns>密文字节数组</returns>
    public static byte[] EncryptRsa(string publicKeyPem, byte[] data)
    {
        var tmpDir  = Path.Combine(Path.GetTempPath(), $"tongsuo_rsa_enc_{Guid.NewGuid():N}");
        Directory.CreateDirectory(tmpDir);
        var keyPath = Path.Combine(tmpDir, "pubkey.pem");
        try
        {
            File.WriteAllText(keyPath, publicKeyPem);
            return RunWithStdin(
                $"pkeyutl -encrypt -pubin -inkey {keyPath} -pkeyopt rsa_padding_mode:oaep -pkeyopt rsa_oaep_md:sha1",
                data);
        }
        finally
        {
            try { Directory.Delete(tmpDir, recursive: true); } catch { /* best-effort */ }
        }
    }

    /// <summary>
    /// 使用 RSA 私钥解密数据（OAEP + SHA-1，与 <c>RsaKey.Decrypt</c> 一致）。
    /// </summary>
    /// <param name="privateKeyPem">RSA 私钥 PEM 字符串（PKCS#8 格式）</param>
    /// <param name="ciphertext">待解密的密文（通过 stdin 传入）</param>
    /// <returns>明文字节数组</returns>
    public static byte[] DecryptRsa(string privateKeyPem, byte[] ciphertext)
    {
        var tmpDir  = Path.Combine(Path.GetTempPath(), $"tongsuo_rsa_dec_{Guid.NewGuid():N}");
        Directory.CreateDirectory(tmpDir);
        var keyPath = Path.Combine(tmpDir, "privkey.pem");
        try
        {
            File.WriteAllText(keyPath, privateKeyPem);
            return RunWithStdin(
                $"pkeyutl -decrypt -inkey {keyPath} -pkeyopt rsa_padding_mode:oaep -pkeyopt rsa_oaep_md:sha1",
                ciphertext);
        }
        finally
        {
            try { Directory.Delete(tmpDir, recursive: true); } catch { /* best-effort */ }
        }
    }

    // -------------------------------------------------------------------------
    // X.509 证书 / CSR 验证
    // -------------------------------------------------------------------------

    /// <summary>
    /// 使用铜锁 CLI 验证证书签名（<c>openssl verify -CAfile</c>）。
    /// </summary>
    /// <param name="certPem">待验证的证书 PEM 字符串</param>
    /// <param name="caPem">CA 证书 PEM 字符串（用于验证签名）</param>
    /// <returns>验证通过返回 true，失败返回 false</returns>
    public static bool VerifyCertificate(string certPem, string caPem)
    {
        var tmpDir   = Path.Combine(Path.GetTempPath(), $"tongsuo_cert_verify_{Guid.NewGuid():N}");
        Directory.CreateDirectory(tmpDir);
        var certPath = Path.Combine(tmpDir, "cert.pem");
        var caPath   = Path.Combine(tmpDir, "ca.pem");
        try
        {
            File.WriteAllText(certPath, certPem);
            File.WriteAllText(caPath, caPem);
            var psi = new ProcessStartInfo(OpenSslBinPath,
                $"verify -CAfile {caPath} -no-CApath -no-CAstore {certPath}")
            {
                RedirectStandardOutput = true,
                RedirectStandardError  = true,
                UseShellExecute        = false,
            };
            using var proc = Process.Start(psi)!;
            proc.StandardOutput.ReadToEnd();
            proc.StandardError.ReadToEnd();
            proc.WaitForExit();
            return proc.ExitCode == 0;
        }
        finally
        {
            try { Directory.Delete(tmpDir, recursive: true); } catch { /* best-effort */ }
        }
    }

    /// <summary>
    /// 使用铜锁 CLI 验证 CSR 自签名（<c>openssl req -verify -noout</c>）。
    /// </summary>
    /// <param name="csrPem">CSR PEM 字符串</param>
    /// <returns>签名有效返回 true，失败返回 false</returns>
    public static bool VerifyCsr(string csrPem)
    {
        var csrBytes = System.Text.Encoding.ASCII.GetBytes(csrPem);
        try
        {
            RunWithStdin("req -verify -noout", csrBytes);
            return true;
        }
        catch (InvalidOperationException)
        {
            return false;
        }
    }

    // -------------------------------------------------------------------------
    // SM2 签名 / 验签 / 加密 / 解密
    // -------------------------------------------------------------------------

    /// <summary>
    /// 使用 SM2 私钥对数据进行签名（SM2withSM3，默认 userId = 1234567812345678）。
    /// </summary>
    /// <param name="privateKeyPem">SM2 私钥 PEM 字符串（PKCS#8 格式）</param>
    /// <param name="data">待签名数据（通过 stdin 传入）</param>
    /// <param name="userId">用户 ID，null 时使用默认值 "1234567812345678"</param>
    /// <returns>DER 编码的 SM2 签名字节数组</returns>
    public static byte[] SignSm2(string privateKeyPem, byte[] data, string? userId = null)
    {
        var resolvedId = userId ?? "1234567812345678";
        var tmpDir  = Path.Combine(Path.GetTempPath(), $"tongsuo_sm2sign_{Guid.NewGuid():N}");
        Directory.CreateDirectory(tmpDir);
        var keyPath = Path.Combine(tmpDir, "privkey.pem");
        try
        {
            File.WriteAllText(keyPath, privateKeyPem);
            var args = $"dgst -sm3 -sign {keyPath} -sigopt distid:{resolvedId}";
            return RunWithStdin(args, data);
        }
        finally
        {
            try { Directory.Delete(tmpDir, recursive: true); } catch { /* best-effort */ }
        }
    }

    /// <summary>
    /// 使用 SM2 公钥验证签名（SM2withSM3，默认 userId = 1234567812345678）。
    /// </summary>
    /// <param name="publicKeyPem">SM2 公钥 PEM 字符串（SubjectPublicKeyInfo 格式）</param>
    /// <param name="data">原始数据（通过 stdin 传入）</param>
    /// <param name="signature">DER 编码的 SM2 签名</param>
    /// <param name="userId">用户 ID，null 时使用默认值 "1234567812345678"</param>
    /// <returns>签名有效返回 true，无效返回 false</returns>
    public static bool VerifySm2(string publicKeyPem, byte[] data, byte[] signature, string? userId = null)
    {
        var resolvedId = userId ?? "1234567812345678";
        var tmpDir  = Path.Combine(Path.GetTempPath(), $"tongsuo_sm2verify_{Guid.NewGuid():N}");
        Directory.CreateDirectory(tmpDir);
        var keyPath = Path.Combine(tmpDir, "pubkey.pem");
        var sigPath = Path.Combine(tmpDir, "sig.der");
        try
        {
            File.WriteAllText(keyPath, publicKeyPem);
            File.WriteAllBytes(sigPath, signature);
            var args = $"dgst -sm3 -verify {keyPath} -sigopt distid:{resolvedId} -signature {sigPath}";
            try
            {
                RunWithStdin(args, data);
                return true;
            }
            catch (InvalidOperationException)
            {
                return false;
            }
        }
        finally
        {
            try { Directory.Delete(tmpDir, recursive: true); } catch { /* best-effort */ }
        }
    }

    /// <summary>
    /// 使用 SM2 公钥加密数据（C1C3C2 格式，GM/T 0003）。
    /// </summary>
    /// <param name="publicKeyPem">SM2 公钥 PEM 字符串（SubjectPublicKeyInfo 格式）</param>
    /// <param name="data">待加密的明文（通过 stdin 传入）</param>
    /// <returns>密文字节数组</returns>
    public static byte[] EncryptSm2(string publicKeyPem, byte[] data)
    {
        var tmpDir  = Path.Combine(Path.GetTempPath(), $"tongsuo_sm2enc_{Guid.NewGuid():N}");
        Directory.CreateDirectory(tmpDir);
        var keyPath = Path.Combine(tmpDir, "pubkey.pem");
        try
        {
            File.WriteAllText(keyPath, publicKeyPem);
            var args = $"pkeyutl -encrypt -pubin -inkey {keyPath}";
            return RunWithStdin(args, data);
        }
        finally
        {
            try { Directory.Delete(tmpDir, recursive: true); } catch { /* best-effort */ }
        }
    }

    /// <summary>
    /// 使用 SM2 私钥解密数据。
    /// </summary>
    /// <param name="privateKeyPem">SM2 私钥 PEM 字符串（PKCS#8 格式）</param>
    /// <param name="ciphertext">待解密的密文（通过 stdin 传入）</param>
    /// <returns>明文字节数组</returns>
    public static byte[] DecryptSm2(string privateKeyPem, byte[] ciphertext)
    {
        var tmpDir  = Path.Combine(Path.GetTempPath(), $"tongsuo_sm2dec_{Guid.NewGuid():N}");
        Directory.CreateDirectory(tmpDir);
        var keyPath = Path.Combine(tmpDir, "privkey.pem");
        try
        {
            File.WriteAllText(keyPath, privateKeyPem);
            var args = $"pkeyutl -decrypt -inkey {keyPath}";
            return RunWithStdin(args, ciphertext);
        }
        finally
        {
            try { Directory.Delete(tmpDir, recursive: true); } catch { /* best-effort */ }
        }
    }

    // -------------------------------------------------------------------------
    // 私有辅助方法
    // -------------------------------------------------------------------------

    /// <summary>
    /// 使用 Tongsuo CLI 为指定 CA 证书和私钥生成 CRL，返回 PEM 字符串。
    /// </summary>
    /// <param name="caCert">CA 证书（用于签发 CRL）</param>
    /// <param name="caKey">CA 私钥（SM2）</param>
    /// <param name="revokedSerial">可选：吊销的证书序列号（十进制），传入后生成含一条吊销记录的 CRL</param>
    /// <returns>PEM 格式 CRL 字符串</returns>
    public static string GenerateCrl(
        TongsuoCrypto.Crypto.X509.Certificate caCert,
        TongsuoCrypto.Crypto.Asymmetric.Sm2Key caKey,
        long? revokedSerial = null)
    {
        // 将证书和私钥写入临时文件
        var tmpDir = Path.Combine(Path.GetTempPath(), $"tongsuo_crl_{Guid.NewGuid():N}");
        Directory.CreateDirectory(tmpDir);

        var certPath  = Path.Combine(tmpDir, "ca.crt");
        var keyPath   = Path.Combine(tmpDir, "ca.key");
        var dbPath    = Path.Combine(tmpDir, "index.txt");
        var crlPath   = Path.Combine(tmpDir, "ca.crl");
        var configPath = Path.Combine(tmpDir, "openssl.cnf");

        try
        {
            File.WriteAllText(certPath, caCert.ToPem());
            File.WriteAllText(keyPath, caKey.ExportPrivateKeyPem());

            if (revokedSerial is long serial)
            {
                // index.txt 序列号为十六进制大写；吊销行格式：
                // 状态\t过期时间\t吊销时间\t序列号\t文件名\t主题
                var hexSerial = serial.ToString("X").PadLeft(2, '0');
                var now = DateTime.UtcNow.ToString("yyMMddHHmmss") + "Z";
                var exp = DateTime.UtcNow.AddDays(30).ToString("yyMMddHHmmss") + "Z";
                File.WriteAllText(dbPath,
                    $"R\t{exp}\t{now}\t{hexSerial}\tunknown\t/CN=Revoked EE\n");
            }
            else
            {
                File.WriteAllText(dbPath, string.Empty);
            }

            // 最小 openssl.cnf，只需 CA 章节
            File.WriteAllText(configPath, $"""
                [ ca ]
                default_ca = CA_default
                [ CA_default ]
                database   = {dbPath}
                certificate = {certPath}
                private_key = {keyPath}
                default_md  = sm3
                default_crl_days = 30
                """);

            var args = $"ca -gencrl -config {configPath} -cert {certPath} -keyfile {keyPath} -out {crlPath}";
            var psi = new ProcessStartInfo(OpenSslBinPath, args)
            {
                RedirectStandardOutput = true,
                RedirectStandardError  = true,
                UseShellExecute        = false,
            };

            using var proc = Process.Start(psi)
                ?? throw new InvalidOperationException($"无法启动 openssl：{OpenSslBinPath}");
            var stderr = proc.StandardError.ReadToEnd();
            proc.WaitForExit();

            if (proc.ExitCode != 0 || !File.Exists(crlPath))
                throw new InvalidOperationException($"openssl ca -gencrl 失败：{stderr}");

            return File.ReadAllText(crlPath);
        }
        finally
        {
            try { Directory.Delete(tmpDir, recursive: true); } catch { /* best-effort */ }
        }
    }

    /// <summary>
    /// 使用 Tongsuo CLI 为给定 SM2 私钥生成自签名 CA 证书（含 CA:TRUE 扩展）。
    /// </summary>
    /// <param name="privateKeyPem">PKCS#8 PEM 格式的 SM2 私钥</param>
    /// <param name="subjectDn">DN 字符串，如 "/CN=Test CA/C=CN"</param>
    /// <returns>PEM 格式证书字符串</returns>
    public static string CreateSm2SelfSignedCaCert(string privateKeyPem, string subjectDn)
    {
        var tmpDir   = Path.Combine(Path.GetTempPath(), $"tongsuo_sm2ca_{Guid.NewGuid():N}");
        Directory.CreateDirectory(tmpDir);
        var keyPath  = Path.Combine(tmpDir, "key.pem");
        var certPath = Path.Combine(tmpDir, "cert.pem");
        try
        {
            File.WriteAllText(keyPath, privateKeyPem);
            var psi = new ProcessStartInfo(OpenSslBinPath,
                $"req -new -x509 -key {keyPath} -out {certPath} -days 365 -subj \"{subjectDn}\" -sm3")
            {
                RedirectStandardOutput = true,
                RedirectStandardError  = true,
                UseShellExecute        = false,
            };
            using var proc = Process.Start(psi)!;
            var stderr = proc.StandardError.ReadToEnd();
            proc.WaitForExit();
            if (proc.ExitCode != 0)
                throw new InvalidOperationException($"openssl req -new -x509 失败：{stderr}");
            return File.ReadAllText(certPath);
        }
        finally
        {
            try { Directory.Delete(tmpDir, recursive: true); } catch { /* best-effort */ }
        }
    }

    /// <summary>
    /// 使用 Tongsuo CLI 以给定 CA 证书 + 私钥对 CSR 进行签发，返回 PEM 格式证书。
    /// 签名算法：SM3。
    /// </summary>
    /// <param name="caCertPem">CA 证书 PEM</param>
    /// <param name="caKeyPem">CA 私钥 PEM（PKCS#8）</param>
    /// <param name="csrPem">待签 CSR PEM</param>
    /// <returns>PEM 格式的已签发证书</returns>
    public static string SignSm2Csr(string caCertPem, string caKeyPem, string csrPem)
    {
        var tmpDir      = Path.Combine(Path.GetTempPath(), $"tongsuo_sm2sign_{Guid.NewGuid():N}");
        Directory.CreateDirectory(tmpDir);
        var caCertPath  = Path.Combine(tmpDir, "cacert.pem");
        var caKeyPath   = Path.Combine(tmpDir, "cakey.pem");
        var csrPath     = Path.Combine(tmpDir, "csr.pem");
        var certOutPath = Path.Combine(tmpDir, "cert.pem");
        try
        {
            File.WriteAllText(caCertPath, caCertPem);
            File.WriteAllText(caKeyPath,  caKeyPem);
            File.WriteAllText(csrPath,    csrPem);
            var psi = new ProcessStartInfo(OpenSslBinPath,
                $"x509 -req -in {csrPath} -CA {caCertPath} -CAkey {caKeyPath} -CAcreateserial -out {certOutPath} -days 365 -sm3")
            {
                RedirectStandardOutput = true,
                RedirectStandardError  = true,
                UseShellExecute        = false,
            };
            using var proc = Process.Start(psi)!;
            var stderr = proc.StandardError.ReadToEnd();
            proc.WaitForExit();
            if (proc.ExitCode != 0)
                throw new InvalidOperationException($"openssl x509 -req 失败：{stderr}");
            return File.ReadAllText(certOutPath);
        }
        finally
        {
            try { Directory.Delete(tmpDir, recursive: true); } catch { /* best-effort */ }
        }
    }

    /// <summary>
    /// 运行对称加密/解密命令，通过 stdin 传入数据。
    /// </summary>
    private static byte[] RunCipherCommand(
        string subcommand,
        string algorithm,
        byte[] key,
        byte[]? iv,
        byte[] data,
        bool encrypt,
        bool noPad)
    {
        var args = new StringBuilder();
        args.Append(subcommand);
        args.Append($" -{algorithm}");
        args.Append($" -K {BytesToHex(key)}");

        if (iv != null)
            args.Append($" -iv {BytesToHex(iv)}");

        if (encrypt)
            args.Append(" -e");
        else
            args.Append(" -d");

        args.Append(" -nosalt");

        if (noPad)
            args.Append(" -nopad");

        return RunWithStdin(args.ToString(), data);
    }

    /// <summary>
    /// 执行 openssl 命令，通过 stdin 传入数据，返回 stdout 原始字节。
    /// </summary>
    /// <param name="arguments">传递给 openssl 的命令行参数</param>
    /// <param name="stdin">写入 stdin 的原始字节，为 null 时不写入</param>
    /// <returns>openssl stdout 的原始字节输出</returns>
    /// <exception cref="InvalidOperationException">命令退出码非 0 时抛出，包含 stderr 内容</exception>
    private static byte[] RunWithStdin(string arguments, byte[]? stdin)
    {
        var psi = new ProcessStartInfo(OpenSslBinPath, arguments)
        {
            RedirectStandardInput  = true,
            RedirectStandardOutput = true,
            RedirectStandardError  = true,
            UseShellExecute        = false,
        };

        using var process = Process.Start(psi)
            ?? throw new InvalidOperationException($"无法启动进程：{OpenSslBinPath}");

        // 写入 stdin（二进制模式）
        if (stdin is { Length: > 0 })
        {
            process.StandardInput.BaseStream.Write(stdin, 0, stdin.Length);
        }
        process.StandardInput.BaseStream.Close();

        // 并发读取 stdout 和 stderr，防止管道死锁
        byte[] stdoutBytes;
        using var msOut = new MemoryStream();
        var stdoutTask = process.StandardOutput.BaseStream.CopyToAsync(msOut);
        var stderrStr  = process.StandardError.ReadToEnd();

        stdoutTask.GetAwaiter().GetResult();
        process.WaitForExit();
        stdoutBytes = msOut.ToArray();

        if (process.ExitCode != 0)
        {
            throw new InvalidOperationException(
                $"openssl 命令失败（exit code {process.ExitCode}）：{OpenSslBinPath} {arguments}\nStderr: {stderrStr}");
        }

        return stdoutBytes;
    }

    /// <summary>
    /// 从 <c>openssl dgst</c> 输出（格式：<c>ALGO(stdin)= hexhash\n</c>）中提取十六进制字符串。
    /// </summary>
    private static string ExtractHexFromDgstOutput(byte[] rawOutput, string algorithm)
    {
        var text = Encoding.ASCII.GetString(rawOutput).Trim();
        // 格式示例：SM3(stdin)= 66c7f0f4...
        var marker = $"{algorithm}(stdin)= ";
        var idx = text.IndexOf(marker, StringComparison.OrdinalIgnoreCase);
        if (idx < 0)
            throw new InvalidOperationException($"无法从输出中解析 {algorithm} 哈希：{text}");
        return text[(idx + marker.Length)..].Trim();
    }

    /// <summary>将字节数组转换为小写十六进制字符串。</summary>
    private static string BytesToHex(byte[] bytes)
        => Convert.ToHexString(bytes).ToLowerInvariant();

    /// <summary>将十六进制字符串转换为字节数组。</summary>
    private static byte[] HexToBytes(string hex)
        => Convert.FromHexString(hex);
}
