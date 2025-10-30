namespace TongsuoCrypto.Utils
{
    internal static class StringUtils
    {
		public static string? StaticString(IntPtr ptr)
		{
			return Marshal.PtrToStringAnsi(ptr);
		}

		public static string PtrToStringAnsi(IntPtr ptr, bool hasOwnership)
		{
			var len = 0;
			for (var i = 0; i < 1024; i++, len++)
			{
				var octet = Marshal.ReadByte(ptr, i);
				if (octet == 0)
					break;
			}

			if (len == 1024)
				return "Invalid string";

			var buf = new byte[len];
			Marshal.Copy(ptr, buf, 0, len);
			if (hasOwnership)
				TongsuoCryptoNative.OPENSSL_free(ptr);
			
			return Encoding.ASCII.GetString(buf, 0, len);
		}
    }
}