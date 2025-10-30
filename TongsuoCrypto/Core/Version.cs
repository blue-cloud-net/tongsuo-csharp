using TongsuoCryptoNative = TongsuoCrypto.Native.TongsuoCryptoNative;

namespace TongsuoCrypto.Core;

/// <summary>
/// Provides version information for the Tongsuo library
/// </summary>
public class Version
{
    private readonly uint raw;

    /// <summary>
    /// Returns the current version of the native library.
    /// </summary>
    public static Version Library
    {
        get { return new Version(GetTongsuoVersionNumber()); }
    }

    /// <summary>
    /// Create a Version from a raw uint value
    /// </summary>
    /// <param name="raw"></param>
    public Version(uint raw)
    {
        this.raw = raw;
    }

    /// <summary>
    /// Major portion of the Version.
    /// </summary>
    public uint Major
    {
        get { return (raw & 0xf0000000) >> 28; }
    }

    /// <summary>
    /// Minor portion of the Version.
    /// </summary>
    public uint Minor
    {
        get { return (raw & 0x0ff00000) >> 20; }
    }

    /// <summary>
    /// Fix portion of the Version.
    /// </summary>
    public uint Fix
    {
        get { return (raw & 0x000ff000) >> 12; }
    }

    /// <summary>
    /// Patch portion of the Version. These should start at 'a' and continue to 'z'.
    /// </summary>
    public char? Patch
    {
        get
        {
            var patch = (raw & 0x00000ff0) >> 4;
            if (patch == 0)
                return null;

            var a = Encoding.ASCII.GetBytes("a")[0];
            var x = a + (patch - 1);
            var ch = Encoding.ASCII.GetString(new[] { (byte)x })[0];

            return ch;
        }
    }

    /// <summary>
    /// Status portion of the Version.
    /// </summary>
    public StatusType Status
    {
        get
        {
            var status = RawStatus;

            if (status == 0)
                return StatusType.Development;
            else if (status == 0xf)
                return StatusType.Release;
            else
                return StatusType.Beta;
        }
    }

    /// <summary>
    /// The raw uint value.
    /// </summary>
    public uint Raw
    {
        get { return raw; }
    }

    /// <summary>
    /// Returns the raw status portion of a Version.
    /// </summary>
    public uint RawStatus
    {
        get { return raw & 0x0000000f; }
    }

    /// <summary>
    /// Conversion to a string.
    /// </summary>
    /// <returns></returns>
    public override string ToString()
    {
        return string.Format("{0}.{1}.{2}{3} {4} (0x{5:x8})",
            Major,
            Minor,
            Fix,
            Patch,
            Status,
            Raw);
    }

    /// <summary>
    /// Gets the version string
    /// </summary>
    /// <param name="formatType">Version information type</param>
    /// <returns>Version string</returns>
    public static string GetVersionString(VersionFormatType formatType = VersionFormatType.TongsuoVersion)
    {
        var versionPtr = TongsuoCryptoNative.OpenSSL_version((int)formatType);

        return Marshal.PtrToStringAnsi(versionPtr) ?? "Unknown Version";
    }

    /// <summary>
    /// Gets the Tongsuo version string
    /// </summary>
    /// <returns>Tongsuo version string</returns>
    public static string GetTongsuoVersionString()
    {
        return GetVersionString(VersionFormatType.TongsuoVersion);
    }

    /// <summary>
    /// Gets the OpenSSL version number
    /// </summary>
    /// <returns>Version number in numeric format</returns>
    public static uint GetOpenSSLVersionNumber()
    {
        return TongsuoCryptoNative.OpenSSL_version_num();
    }

    /// <summary>
    /// Gets the Tongsuo version number
    /// </summary>
    /// <returns>Version number in numeric format</returns>
    public static uint GetTongsuoVersionNumber()
    {
        return TongsuoCryptoNative.Tongsuo_version_num();
    }
}