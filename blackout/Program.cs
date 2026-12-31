using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Threading;
using System.Windows.Forms;
using Microsoft.Win32.SafeHandles;

internal static class Program
{
    internal static volatile bool StopRequested;
    internal static string ExitReason = "input";
    private static long lastLease = Stopwatch.GetTimestamp();
    [DllImport("kernel32.dll")]
    private static extern uint WTSGetActiveConsoleSessionId();
    [DllImport("user32.dll", SetLastError = true)]
    private static extern IntPtr OpenInputDesktop(uint flags, bool inherit, uint access);
    [DllImport("user32.dll")]
    private static extern bool CloseDesktop(IntPtr desktop);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern bool GetUserObjectInformation(IntPtr obj, int index, System.Text.StringBuilder value, int size, out int needed);

    internal static bool DesktopAvailable()
    {
        using (Process self = Process.GetCurrentProcess())
            if ((uint)self.SessionId != WTSGetActiveConsoleSessionId()) return false;
        IntPtr desktop = OpenInputDesktop(0, false, 1);
        if (desktop == IntPtr.Zero) return false;
        try
        {
            int needed;
            var name = new System.Text.StringBuilder(256);
            return GetUserObjectInformation(desktop, 2, name, 512, out needed) && name.ToString() == "Default";
        }
        finally { CloseDesktop(desktop); }
    }

    private static void ReadLease()
    {
        try
        {
            string line;
            while ((line = Console.ReadLine()) != null)
            {
                if (line == "STOP") { ExitReason = "controller_stop"; break; }
                if (line == "PING") Interlocked.Exchange(ref lastLease, Stopwatch.GetTimestamp());
            }
        }
        catch (System.IO.IOException) { }
        StopRequested = true;
    }

    internal static bool LeaseExpired()
    {
        return (Stopwatch.GetTimestamp() - Interlocked.Read(ref lastLease)) / (double)Stopwatch.Frequency > 5;
    }

    internal static void Report(string text)
    {
        try { Console.WriteLine(text); Console.Out.Flush(); }
        catch (System.IO.IOException) { StopRequested = true; }
    }
    [DllImport("user32.dll")]
    private static extern bool SetProcessDpiAwarenessContext(IntPtr context);

    [STAThread]
    private static void Main(string[] args)
    {
        if (args.Length == 3 && args[0] == "--backlight")
        {
            Backlight.Run(args[1], args[2]);
            return;
        }

        // Parent registers our PID before START; no window can race registration.
        if (args.Length != 1 || args[0] != "--managed" || Console.ReadLine() != "START") return;
        if (!DesktopAvailable()) { Environment.ExitCode = 11; return; }
        Interlocked.Exchange(ref lastLease, Stopwatch.GetTimestamp());
        new Thread(ReadLease) { IsBackground = true }.Start();
        bool firstInstance;
        using (Mutex instance = new Mutex(true, @"Local\BlackScreenOverlay", out firstInstance))
        {
            if (!firstInstance)
            { Environment.ExitCode = 10; return; }

            try
            {
                SetProcessDpiAwarenessContext(new IntPtr(-4)); // Per-monitor DPI awareness v2.
                Application.SetUnhandledExceptionMode(UnhandledExceptionMode.ThrowException);
                using (ApplicationContext context = new ApplicationContext())
                {
                    ShowOverlay(context, true);
                }
            }
            catch (Exception error)
            {
                Report("ERROR " + error.GetType().Name);
                Environment.ExitCode = 20;
            }
            finally { Report("EXIT " + ExitReason); }
        }
    }

    private static void ShowOverlay(ApplicationContext context, bool dimBacklight)
    {
        var windows = new List<BlackWindow>();
        try
        {
            BlackWindow primary = new BlackWindow(Screen.PrimaryScreen.Bounds);
            windows.Add(primary);
            context.MainForm = primary;
            foreach (Screen screen in Screen.AllScreens)
            {
                if (screen.Primary)
                    continue;

                var window = new BlackWindow(screen.Bounds);
                windows.Add(window);
                window.FormClosed += delegate { primary.Close(); };
                window.Show();
            }

            primary.Shown += delegate
            {
                if (StopRequested || !DesktopAvailable()) { primary.Close(); return; }
                primary.Activate();
                Report("VISIBLE");
                if (dimBacklight)
                    primary.BeginInvoke((MethodInvoker)Backlight.Start);
            };
            Application.Run(context);
        }
        finally
        {
            foreach (BlackWindow window in windows)
                window.Dispose();
        }
    }
}

internal sealed class BlackWindow : Form
{
    private readonly System.Windows.Forms.Timer leaseTimer = new System.Windows.Forms.Timer();
    private const int SetCursorMessage = 0x0020;
    private const int DisplayChange = 0x007E;
    private const int PowerBroadcast = 0x0218;
    private const int SessionChange = 0x02B1;
    private const int KeyDownMessage = 0x0100;
    private const int KeyUpMessage = 0x0101;
    private const int SystemKeyDown = 0x0104;
    private const int SystemKeyUp = 0x0105;
    private const int LeftDown = 0x0201;
    private const int LeftUp = 0x0202;
    private const int RightDown = 0x0204;
    private const int RightUp = 0x0205;
    private const int MiddleDown = 0x0207;
    private const int MiddleUp = 0x0208;
    private const int VerticalWheel = 0x020A;
    private const int ExtraDown = 0x020B;
    private const int ExtraUp = 0x020C;
    private const int HorizontalWheel = 0x020E;
    private const int PointerWheel = 0x024E;
    private const int PointerHorizontalWheel = 0x024F;

    private readonly HashSet<int> pressedKeys = new HashSet<int>();
    private readonly HashSet<int> pressedButtons = new HashSet<int>();

    [DllImport("user32.dll")]
    private static extern IntPtr SetCursor(IntPtr cursor);

    [DllImport("wtsapi32.dll")]
    private static extern bool WTSRegisterSessionNotification(IntPtr window, int flags);

    [DllImport("wtsapi32.dll")]
    private static extern bool WTSUnRegisterSessionNotification(IntPtr window);

    internal BlackWindow(Rectangle bounds)
    {
        AutoScaleMode = AutoScaleMode.None;
        FormBorderStyle = FormBorderStyle.None;
        ShowInTaskbar = false;
        StartPosition = FormStartPosition.Manual;
        TopMost = true;
        BackColor = Color.Black;
        Bounds = bounds;
        Text = "SentinelBlackout";
        leaseTimer.Interval = 100;
        leaseTimer.Tick += delegate
        {
            if (Program.StopRequested || Program.LeaseExpired())
            { Program.ExitReason = "lease_ended"; Close(); }
        };
        leaseTimer.Start();
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing) leaseTimer.Dispose();
        base.Dispose(disposing);
    }

    protected override void OnHandleCreated(EventArgs e)
    {
        base.OnHandleCreated(e);
        WTSRegisterSessionNotification(Handle, 0); // This session only.
    }

    protected override void OnHandleDestroyed(EventArgs e)
    {
        WTSUnRegisterSessionNotification(Handle);
        base.OnHandleDestroyed(e);
    }

    protected override void WndProc(ref Message message)
    {
        switch (message.Msg)
        {
            case SetCursorMessage:
                SetCursor(IntPtr.Zero);
                message.Result = new IntPtr(1);
                return;
            case LeftDown:
            case RightDown:
            case MiddleDown:
            case ExtraDown:
                pressedButtons.Add(ButtonId(message, message.Msg));
                Capture = true;
                return;
            case LeftUp:
            case RightUp:
            case MiddleUp:
            case ExtraUp:
                // The release from opening the shortcut has no matching press here.
                if (pressedButtons.Remove(ButtonId(message, message.Msg - 1)))
                    Close();
                return;
            case VerticalWheel:
            case HorizontalWheel:
            case PointerWheel:
            case PointerHorizontalWheel:
                Close();
                return;
            case KeyDownMessage:
            case SystemKeyDown:
                // A held key from opening the shortcut may send repeated key-downs.
                if ((message.LParam.ToInt64() & (1L << 30)) == 0)
                    pressedKeys.Add(message.WParam.ToInt32());
                break;
            case KeyUpMessage:
            case SystemKeyUp:
                if (pressedKeys.Remove(message.WParam.ToInt32()))
                {
                    Close();
                    return;
                }
                break;
            case DisplayChange:
                Program.ExitReason = "display_changed";
                Close();
                return;
            case PowerBroadcast:
                if (message.WParam.ToInt32() == 4) // Suspending.
                {
                    Program.ExitReason = "suspend";
                    Close();
                }
                break;
            case SessionChange:
                int change = message.WParam.ToInt32();
                if (change == 2 || change == 4 || change == 7) // Disconnect or lock.
                {
                    Program.ExitReason = "session_changed";
                    Close();
                }
                break;
        }

        base.WndProc(ref message);
    }

    private static int ButtonId(Message message, int downMessage)
    {
        return downMessage == ExtraDown
            ? downMessage + (int)(message.WParam.ToInt64() >> 16)
            : downMessage;
    }
}

internal static class Backlight
{
    private const uint QuerySupported = 0x230494;
    private const uint QueryBrightness = 0x230498;
    private const uint SetBrightness = 0x23049C;
    private const byte AcAndDc = 3;

    [DllImport("kernel32.dll")]
    private static extern uint WTSGetActiveConsoleSessionId();

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern SafeFileHandle CreateFile(string path, uint access, uint share,
        IntPtr security, uint disposition, uint flags, IntPtr template);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool DeviceIoControl(SafeFileHandle device, uint code,
        byte[] input, uint inputSize, byte[] output, uint outputSize, out uint returned, IntPtr overlapped);

    internal static void Start()
    {
        using (Process parent = Process.GetCurrentProcess())
        {
            // A remote or disconnected user session must not dim the physical console.
            if ((uint)parent.SessionId != WTSGetActiveConsoleSessionId())
                return;

            var launch = new ProcessStartInfo(Application.ExecutablePath,
                string.Format(CultureInfo.InvariantCulture, "--backlight {0} {1}",
                    parent.Id, parent.StartTime.ToUniversalTime().Ticks));
            launch.UseShellExecute = false;
            launch.CreateNoWindow = true;
            try
            {
                using (Process worker = Process.Start(launch)) { }
            }
            catch (System.ComponentModel.Win32Exception)
            {
                // The overlay can still work when the device or helper is unavailable.
            }
        }
    }

    internal static void Run(string parentId, string startedAt)
    {
        int id;
        long ticks;
        if (!int.TryParse(parentId, out id) || !long.TryParse(startedAt, out ticks))
            return;

        try
        {
            using (Process parent = Process.GetProcessById(id))
            using (var panel = new Mutex(false, @"Local\BlackScreenBacklight"))
            {
                if (parent.StartTime.ToUniversalTime().Ticks != ticks)
                    return;

                while (!TryLock(panel))
                {
                    if (parent.HasExited)
                        return;
                }

                try
                {
                    uint session = (uint)parent.SessionId;
                    if (!parent.HasExited && session == WTSGetActiveConsoleSessionId())
                        DimUntilClosed(parent, session);
                }
                finally
                {
                    panel.ReleaseMutex();
                }
            }
        }
        catch (ArgumentException) { } // The overlay already exited.
        catch (InvalidOperationException) { } // The overlay exited during initialization.
        catch (System.ComponentModel.Win32Exception) { }
    }

    private static bool TryLock(Mutex panel)
    {
        try { return panel.WaitOne(100); }
        catch (AbandonedMutexException) { return true; }
    }

    private static void DimUntilClosed(Process parent, uint session)
    {
        var original = new byte[3];
        using (SafeFileHandle device = OpenPanel())
        {
            uint levels;
            var supported = new byte[256];
            if (device.IsInvalid ||
                !Control(device, QuerySupported, null, supported, out levels) || levels == 0 ||
                !ReadBrightness(device, original))
                return;

            byte minimum = supported[0];
            for (int i = 1; i < levels; i++)
                minimum = Math.Min(minimum, supported[i]);

            if ((original[1] == minimum && original[2] == minimum) || parent.HasExited)
                return;

            if (!WriteBrightness(device, minimum, minimum))
                return;
        }

        try
        {
            // This independent process restores brightness even if the overlay is killed.
            while (!parent.WaitForExit(200) && session == WTSGetActiveConsoleSessionId()) { }
        }
        finally
        {
            RestoreBrightness(original);
        }
    }

    private static SafeFileHandle OpenPanel()
    {
        return CreateFile(@"\\.\LCD", 0, 3, IntPtr.Zero, 3, 0, IntPtr.Zero);
    }

    private static void RestoreBrightness(byte[] original)
    {
        var current = new byte[3];
        for (int attempt = 0; attempt < 5; attempt++)
        {
            using (SafeFileHandle device = OpenPanel())
            {
                if (!device.IsInvalid)
                {
                    if (ReadBrightness(device, current) &&
                        current[1] == original[1] && current[2] == original[2])
                        return;

                    WriteBrightness(device, original[1], original[2]);
                }
            }
            Thread.Sleep(100); // The panel applies brightness asynchronously.
        }
    }

    private static bool ReadBrightness(SafeFileHandle device, byte[] value)
    {
        uint returned;
        return Control(device, QueryBrightness, null, value, out returned) && returned == value.Length;
    }

    private static bool WriteBrightness(SafeFileHandle device, byte ac, byte dc)
    {
        uint returned;
        return Control(device, SetBrightness, new byte[] { AcAndDc, ac, dc }, null, out returned);
    }

    private static bool Control(SafeFileHandle device, uint code, byte[] input, byte[] output, out uint returned)
    {
        return DeviceIoControl(device, code, input, input == null ? 0 : (uint)input.Length,
            output, output == null ? 0 : (uint)output.Length, out returned, IntPtr.Zero);
    }
}
