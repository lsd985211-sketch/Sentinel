using System;
using System.Collections.Generic;
using System.IO;
using System.Text.RegularExpressions;
using System.Threading.Tasks;
using Windows.Media.Capture;
using Windows.Media.MediaProperties;
using Windows.Security.Authorization.AppCapabilityAccess;
using Windows.Storage;

// Sentinel on-demand camera helper.
// Runs inside the packaged app identity (webcam capability) so only this
// package needs camera consent; unpackaged desktop apps stay denied.
class Program
{
    static int Main(string[] args)
    {
        Stage("main args=" + string.Join(" ", args));
        string outPath = null;
        int timeoutMs = 6000;
        int wantW = 0, wantH = 0;
        for (int i = 0; i < args.Length; i++)
        {
            if (args[i] == "--out" && i + 1 < args.Length) outPath = args[++i];
            else if (args[i] == "--timeout" && i + 1 < args.Length)
            {
                int v;
                if (int.TryParse(args[++i], out v)) timeoutMs = v;
            }
            else if (args[i] == "--width" && i + 1 < args.Length)
            {
                int v;
                if (int.TryParse(args[++i], out v)) wantW = v;
            }
            else if (args[i] == "--height" && i + 1 < args.Length)
            {
                int v;
                if (int.TryParse(args[++i], out v)) wantH = v;
            }
        }
        if (string.IsNullOrEmpty(outPath))
        {
            string name = "capture-" + DateTime.Now.ToString("yyyyMMdd-HHmmss-fff") + ".jpg";
            outPath = Path.Combine(ApplicationData.Current.LocalFolder.Path, name);
        }
        Stage("out=" + outPath);

        // 单次请求令牌：只有哨兵在启动前写入的短期请求才允许抓拍。
        // 同用户恶意程序理论上可伪造该文件，但这能阻止"随手启动该应用取照"。
        string reqPath = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "Sentinel", "cam-request.json");
        try
        {
            if (!File.Exists(reqPath))
            {
                Stage("no-request");
                WriteResult(outPath, false, "no_request");
                return 2;
            }
            string req = File.ReadAllText(reqPath);
            Match m = Regex.Match(req, "\"exp\"\\s*:\\s*([0-9]+)");
            long exp = m.Success ? long.Parse(m.Groups[1].Value) : 0;
            // 请求里可带期望分辨率（0/缺省 = 用该设备支持的最高分辨率）
            Match mw = Regex.Match(req, "\"width\"\\s*:\\s*([0-9]+)");
            Match mh = Regex.Match(req, "\"height\"\\s*:\\s*([0-9]+)");
            int rw = 0, rh = 0;
            if (mw.Success && int.TryParse(mw.Groups[1].Value, out rw)) wantW = rw;
            if (mh.Success && int.TryParse(mh.Groups[1].Value, out rh)) wantH = rh;
            File.Delete(reqPath);
            if (exp < DateTimeOffset.UtcNow.ToUnixTimeSeconds())
            {
                Stage("request-expired");
                WriteResult(outPath, false, "request_expired");
                return 2;
            }
            Stage("request-ok want=" + wantW + "x" + wantH);
        }
        catch (Exception ex)
        {
            Stage("request-error " + ex.GetType().Name + ": " + ex.Message);
            WriteResult(outPath, false, "request_error: " + ex.Message);
            return 2;
        }

        try
        {
            Task<Result> task = GrabAsync(outPath, wantW, wantH);
            if (!task.Wait(Math.Max(2000, timeoutMs)))
            {
                Stage("wait timeout");
                WriteResult(outPath, false, "timeout");
                return 3;
            }
            if (!task.Result.ok)
            {
                WriteResult(outPath, false, task.Result.err);
                return 1;
            }
            WriteResult(outPath, true, "", task.Result.width, task.Result.height);
            return 0;
        }
        catch (Exception ex)
        {
            Stage("main exception " + ex.GetType().Name + ": " + ex.Message);
            WriteResult(outPath, false, ex.GetType().Name + ": " + ex.Message);
            return 1;
        }
    }

    private static void Stage(string msg)
    {
        try
        {
            string p = Path.Combine(ApplicationData.Current.LocalFolder.Path, "stage.log");
            File.AppendAllText(p, DateTime.Now.ToString("HH:mm:ss.fff") + " " + msg + "\r\n");
        }
        catch
        {
        }
    }

    private struct Result
    {
        public bool ok;
        public string err;
        public int width;
        public int height;
    }

    // 从设备支持的照片流里挑最合适的一档：
    //   wantW > 0 → 优先"不小于目标里最小的一档"，没有则退到最大的一档；
    //   wantW = 0 → 直接取最大一档。
    private static ImageEncodingProperties PickEncoding(MediaCapture capture, int wantW)
    {
        ImageEncodingProperties best = null;
        uint bestW = 0;
        var seen = new List<string>();
        try
        {
            var props = capture.VideoDeviceController.GetAvailableMediaStreamProperties(MediaStreamType.Photo);
            Stage("photo-props=" + props.Count);
            foreach (var p in props)
            {
                uint pw = 0, ph = 0;
                var iep = p as ImageEncodingProperties;
                if (iep != null)
                {
                    pw = iep.Width;
                    ph = iep.Height;
                }
                else
                {
                    var vep = p as VideoEncodingProperties;
                    if (vep != null)
                    {
                        pw = vep.Width;
                        ph = vep.Height;
                    }
                }
                if (pw == 0 || ph == 0) continue;
                seen.Add(pw + "x" + ph);
                bool better;
                if (wantW <= 0)
                {
                    better = pw > bestW;
                }
                else
                {
                    bool curAbove = bestW >= (uint)wantW;
                    bool newAbove = pw >= (uint)wantW;
                    if (best == null) better = true;
                    else if (newAbove && !curAbove) better = true;
                    else if (newAbove && curAbove) better = pw < bestW;
                    else if (!newAbove && !curAbove) better = pw > bestW;
                    else better = false;
                }
                if (better)
                {
                    var chosen = ImageEncodingProperties.CreateJpeg();
                    chosen.Width = pw;
                    chosen.Height = ph;
                    best = chosen;
                    bestW = pw;
                }
            }
            Stage("photo-supported=" + string.Join(",", seen));
        }
        catch (Exception ex)
        {
            Stage("photo-props-failed " + ex.GetType().Name + ": " + ex.Message);
        }
        if (best != null)
        {
            Stage("photo-picked=" + best.Width + "x" + best.Height);
        }
        return best;
    }

    private static async Task<Result> GrabAsync(string outPath, int wantW, int wantH)
    {
        try
        {
            try
            {
                AppCapabilityAccessStatus st = AppCapability.Create("Webcam").CheckAccess();
                Stage("capability=" + st);
            }
            catch (Exception ce)
            {
                Stage("capability-check-failed " + ce.GetType().Name + ": " + ce.Message);
            }
            Stage("capture-new");
            var capture = new MediaCapture();
            Stage("init-start");
            await capture.InitializeAsync();
            Stage("init-done");

            ImageEncodingProperties encoding = PickEncoding(capture, wantW);
            if (encoding == null)
            {
                // 设备没有暴露照片流属性时，退到显式尺寸（0 = 驱动默认）
                encoding = ImageEncodingProperties.CreateJpeg();
                if (wantW > 0) encoding.Width = (uint)wantW;
                if (wantH > 0) encoding.Height = (uint)wantH;
                Stage("photo-fallback=" + encoding.Width + "x" + encoding.Height);
            }

            StorageFolder folder = ApplicationData.Current.LocalFolder;
            Stage("createfile-start");
            StorageFile tmp = await folder.CreateFileAsync("sentinelcam-tmp.jpg",
                CreationCollisionOption.ReplaceExisting);
            Stage("createfile-done");
            await capture.CapturePhotoToStorageFileAsync(encoding, tmp);
            Stage("capture-done");
            string dir = Path.GetDirectoryName(outPath);
            if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
            File.Copy(tmp.Path, outPath, true);
            Stage("copied " + tmp.Path);

            int w = 0, h = 0;
            JpegSize(outPath, out w, out h);
            Stage("actual=" + w + "x" + h);
            return new Result { ok = true, err = "", width = w, height = h };
        }
        catch (Exception ex)
        {
            Stage("grab exception " + ex.GetType().Name + ": " + ex.Message);
            return new Result { ok = false, err = ex.GetType().Name + ": " + ex.Message };
        }
    }

    // 直接从 JPEG 的 SOF 段取宽高，避免额外依赖 System.Drawing。
    private static void JpegSize(string path, out int w, out int h)
    {
        w = 0;
        h = 0;
        try
        {
            byte[] b = File.ReadAllBytes(path);
            int i = 2;
            while (i + 9 < b.Length)
            {
                if (b[i] != 0xFF) { i++; continue; }
                byte marker = b[i + 1];
                if (marker == 0xD8 || marker == 0x01 || (marker >= 0xD0 && marker <= 0xD7))
                {
                    i += 2;
                    continue;
                }
                int len = (b[i + 2] << 8) | b[i + 3];
                if (marker >= 0xC0 && marker <= 0xCF
                    && marker != 0xC4 && marker != 0xC8 && marker != 0xCC)
                {
                    h = (b[i + 5] << 8) | b[i + 6];
                    w = (b[i + 7] << 8) | b[i + 8];
                    return;
                }
                i += 2 + len;
            }
        }
        catch
        {
        }
    }

    private static void WriteResult(string outPath, bool ok, string err,
                                    int width = 0, int height = 0)
    {
        try
        {
            string json = "{\"ok\":" + (ok ? "true" : "false") + ",\"error\":\"" +
                (err ?? "").Replace("\\", "\\\\").Replace("\"", "\\\"") +
                "\",\"width\":" + width + ",\"height\":" + height + "}";
            File.WriteAllText(outPath + ".json", json);
        }
        catch
        {
        }
    }
}
