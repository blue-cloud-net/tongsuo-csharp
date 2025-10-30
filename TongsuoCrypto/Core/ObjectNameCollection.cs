namespace TongsuoCrypto.Core;

public class ObjectNameCollection
{
    [StructLayout(LayoutKind.Sequential)]
    struct OBJ_NAME
    {
        public int type;
        public int alias;
        public IntPtr name;
        public IntPtr data;
    };

    private List<string> data = new List<string>();

    public ObjectNameCollection(ObjectNameType type, bool isSorted)
    {
        if (isSorted)
            TongsuoCryptoNative.OBJ_NAME_do_all_sorted((int)type, BindObjectName, IntPtr.Zero);
        else
            TongsuoCryptoNative.OBJ_NAME_do_all((int)type, BindObjectName, IntPtr.Zero);
    }

    public IReadOnlyList<string> Data => data;

    private void BindObjectName(IntPtr ptr, IntPtr arg)
    {
        var name = (OBJ_NAME)
            (Marshal.PtrToStructure(ptr, typeof(OBJ_NAME)) 
            ?? throw new InvalidOperationException($"Failed to marshal OBJ_NAME structure from pointer 0x{ptr:X}"));

        var str = Marshal.PtrToStringAnsi(name.name) ?? string.Empty;
        if (!string.IsNullOrEmpty(str))
        {
            data.Add(str);
        }
    }
}