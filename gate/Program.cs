// SentinelGate.exe - 计划任务的轻量闸门（不是常驻进程）。
//
// 背景：看门狗每分钟、采集器每 10 秒被任务计划唤醒一次。直接拉起打包后的
// SentinelTask.exe（PyInstaller 运行时）单次约 0.39 秒，采集器的 cmd+findstr
// 单次约 0.17 秒；未武装时这些唤醒全部是无意义开销。本闸门用原生 .NET 读一次
// state.json：未武装直接返回 0（不再拉起重型进程），武装时再交给原流程。
//
// 为什么用 C# 而不是再起一个 Python：闸门自身的开销必须远小于被省掉的那次启动，
// 否则优化没有意义。原生小程序冷启动约 0.02 秒。
//
// 用法（由 register-sentinel-task.ps1 注册，不由人手动调用）：
//   SentinelGate.exe collector --state <state.json> --script <collect-security-events.ps1>
//   SentinelGate.exe watchdog  --state <state.json> --task <SentinelTask.exe> [--taskargs <args>]
//
// 退出码：0 = 本轮无动作或子流程成功；非 0 = 子流程的退出码。
// 闸门内部异常时：看门狗路径会退回完整流程（保护不得因闸门失效而静默消失），
// 采集器路径按"未武装"处理（与原 cmd 闸门行为一致）。
using System;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Text.RegularExpressions;

internal static class Program
{
    private static int Main(string[] args)
    {
        string task = Arg(args, "--task");
        string taskArgs = Arg(args, "--taskargs");
        try
        {
            if (args.Length == 0) return 0;
            string mode = args[0].ToLowerInvariant();
            string state = Arg(args, "--state");

            if (mode == "collector")
            {
                // 未武装：采集器无事可做，直接返回成功（不再产生任务失败记录）。
                if (!IsArmed(state)) return 0;
                string script = Arg(args, "--script");
                if (string.IsNullOrEmpty(script) || !File.Exists(script)) return 0;
                string powershell = Path.Combine(
                    Environment.GetFolderPath(Environment.SpecialFolder.Windows),
                    @"System32\WindowsPowerShell\v1.0\powershell.exe");
                if (!File.Exists(powershell)) return 0;
                string psArgs = string.Format(CultureInfo.InvariantCulture,
                    "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File \"{0}\" -StatePath \"{1}\"",
                    script, state);
                return Run(powershell, psArgs, null);
            }

            if (mode == "watchdog")
            {
                // 未武装：心跳/重启/锁屏兜底都没有意义，直接返回。
                if (!IsArmed(state)) return 0;
                if (string.IsNullOrEmpty(task) || !File.Exists(task)) return 0;
                return Run(task, taskArgs, Path.GetDirectoryName(task));
            }

            return 0;
        }
        catch
        {
            // 异常时把控制权交回完整流程（仅看门狗有可回退的目标）。
            try
            {
                if (!string.IsNullOrEmpty(task) && File.Exists(task))
                    return Run(task, taskArgs, Path.GetDirectoryName(task));
            }
            catch { }
            return 0;
        }
    }

    private static string Arg(string[] args, string name)
    {
        if (args == null) return null;
        for (int i = 0; i + 1 < args.Length; i++)
        {
            if (string.Equals(args[i], name, StringComparison.OrdinalIgnoreCase))
                return args[i + 1];
        }
        return null;
    }

    /// <summary>state.json 里的武装标志。读不到或格式异常一律视为未武装（失败即关闭）。</summary>
    private static bool IsArmed(string path)
    {
        try
        {
            if (string.IsNullOrEmpty(path) || !File.Exists(path)) return false;
            string text = File.ReadAllText(path);
            return Regex.IsMatch(text, "\"armed\"\\s*:\\s*true",
                                 RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
        }
        catch
        {
            return false;
        }
    }

    private static int Run(string exe, string args, string workingDir)
    {
        var psi = new ProcessStartInfo(exe, args ?? "")
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            WindowStyle = ProcessWindowStyle.Hidden,
            WorkingDirectory = string.IsNullOrEmpty(workingDir)
                ? Path.GetDirectoryName(exe) ?? Environment.CurrentDirectory
                : workingDir
        };
        using (Process p = Process.Start(psi))
        {
            if (p == null) return 0;
            p.WaitForExit();
            return p.ExitCode;
        }
    }
}
