namespace TongsuoCrypto.Core;

/// <summary>
/// Base class for all wrapper classes
/// </summary>
public abstract class BaseWapper : IDisposable
{
    private IntPtr _ptr;
    private bool _owner = true;
    private bool _isDisposed = false;
    
    protected BaseWapper(
        IntPtr ptr,
        bool takeOwnership = true)
    {
        _ptr = ptr;
        _owner = takeOwnership;
        if (_ptr != IntPtr.Zero)
        {
            this.OnNewHandle(_ptr);
        }
    }

    /// <summary>
    /// gets/sets whether the object owns the Native pointer
    /// </summary>
    public virtual bool IsOwner
    {
        get => _owner;
        internal set => _owner = value;
    }

    /// <summary>
    /// Raw unmanaged pointer
    /// </summary>
    public IntPtr Handle => _ptr;

    /// <summary>
    /// Do nothing in the base class.
    /// </summary>
    /// <param name="ptr"></param>
    internal virtual void OnNewHandle(IntPtr ptr)
    {
    }
    protected abstract void OnDispose();

    public void Dispose()
    {
        if (!_isDisposed && _owner && _ptr != IntPtr.Zero)
        {
            OnDispose();

            _ptr = IntPtr.Zero;
            GC.SuppressFinalize(this);
        }

        _isDisposed = true;

    }

    ~BaseWapper()
    {
        Dispose();
    }
}