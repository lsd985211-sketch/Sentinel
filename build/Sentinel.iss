; Sentinel for Windows x64
#ifndef AppVersion
  #error Build with build-installer.ps1
#endif
#ifndef StageDir
  #define StageDir "..\stage\app"
#endif
#ifndef OutputDir
  #define OutputDir "..\dist"
#endif

[Setup]
AppId={{7F2C9E4A-1B3D-4C8F-9E21-5A6D8B0C3F72}
AppName=哨兵控制台
AppVersion={#AppVersion}
AppPublisher=Sentinel
; 64-bit install must be explicit: the Inno process is 32-bit, {pf} would resolve to Program Files (x86).
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
DefaultDirName={autopf}\Sentinel
; Never reuse a previous (possibly wrong-architecture / test) directory.
UsePreviousAppDir=no
DefaultGroupName=哨兵控制台
DisableProgramGroupPage=yes
PrivilegesRequired=admin
; Only the isolated /SKIPPOST file check can run without elevation.
PrivilegesRequiredOverridesAllowed=commandline
UsePreviousPrivileges=no
Uninstallable=not SkipPostInstall()
CreateUninstallRegKey=not SkipPostInstall()
OutputDir={#OutputDir}
OutputBaseFilename=Sentinel-Setup-{#AppVersion}
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
SetupIconFile=..\icons\setup.ico
DisableWelcomePage=yes
DisableDirPage=auto
DisableReadyPage=no
AppPublisherURL=https://github.com/lsd985211-sketch/Sentinel
; Inno's own log (extract/copy/exec/error codes) + our business log = one support trail.
SetupLogging=yes
ShowLanguageDialog=no
CloseApplications=yes
RestartApplications=no
UninstallDisplayIcon={app}\SentinelConsole.exe
UninstallDisplayName=哨兵控制台
VersionInfoVersion={#AppVersion}.0
VersionInfoCompany=Sentinel
VersionInfoDescription=哨兵控制台 安装程序
VersionInfoProductName=哨兵控制台

[Languages]
Name: "chinesesimplified"; MessagesFile: "compiler:Languages\ChineseSimplified.isl"

[Tasks]
Name: "desktopicon"; Description: "创建桌面快捷方式"; GroupDescription: "附加图标:"; Flags: checkedonce

[Files]
Source: "{#StageDir}\*"; DestDir: "{app}"; Flags: recursesubdirs createallsubdirs ignoreversion

[InstallDelete]
; Only code and camera payload are rebuilt. User data lives in %LOCALAPPDATA%\Sentinel
; and C:\ProgramData\Sentinel, both outside {app}, so upgrades never touch it.
Type: filesandordirs; Name: "{app}\_internal"
Type: filesandordirs; Name: "{app}\camera"
Type: filesandordirs; Name: "{app}\__pycache__"
Type: files; Name: "{app}\Sentinel.exe"
Type: files; Name: "{app}\SentinelConsole.exe"
Type: files; Name: "{app}\SentinelTask.exe"

[Icons]
Name: "{commondesktop}\哨兵控制台"; Filename: "{app}\SentinelConsole.exe"; IconFilename: "{app}\_internal\icons\sentinel.ico"; Tasks: desktopicon; Check: not SkipPostInstall()
Name: "{group}\哨兵控制台"; Filename: "{app}\SentinelConsole.exe"; IconFilename: "{app}\_internal\icons\sentinel.ico"; Check: not SkipPostInstall()
Name: "{group}\卸载哨兵"; Filename: "{uninstallexe}"; Check: not SkipPostInstall()

[Run]
Filename: "{app}\SentinelConsole.exe"; Description: "启动哨兵控制台"; Flags: postinstall nowait skipifsilent; Check: not SkipPostInstall()

[UninstallRun]
; Unregister first, then kill: killing the SYSTEM guard while its task still exists can
; make Task Scheduler restart it before the unregister command gets to run.
Filename: "{cmd}"; Parameters: "/c mkdir ""{commonappdata}\Sentinel"" 2>nul & ""{app}\Sentinel.exe"" install-tasks --unregister >> ""{commonappdata}\Sentinel\install.log"" 2>&1"; Flags: runhidden; RunOnceId: "unregister-tasks"
; Remove the optional camera component if installed by Sentinel.
Filename: "{app}\Sentinel.exe"; Parameters: "uninstall-camera"; Flags: runhidden; RunOnceId: "uninstall-camera"
Filename: "{sys}\taskkill.exe"; Parameters: "/IM SentinelConsole.exe /F"; Flags: runhidden; RunOnceId: "kill-console"
Filename: "{sys}\taskkill.exe"; Parameters: "/IM SentinelTask.exe /F"; Flags: runhidden; RunOnceId: "kill-task"
Filename: "{sys}\taskkill.exe"; Parameters: "/IM Sentinel.exe /F"; Flags: runhidden; RunOnceId: "kill-cli"

[UninstallDelete]
Type: filesandordirs; Name: "{app}"

[Code]
const
  UninstallKey = 'Software\Microsoft\Windows\CurrentVersion\Uninstall\{7F2C9E4A-1B3D-4C8F-9E21-5A6D8B0C3F72}_is1';

var
  PausedTaskNames: TArrayOfString;

function DataDir(): String;
begin
  Result := ExpandConstant('{commonappdata}\Sentinel');
end;

// Inno can only write ANSI(GBK); business steps write through cmd/PowerShell.
// Keep two files so neither stream ever mixes encodings.
function InnoLogPath(): String;
begin
  Result := DataDir() + '\install-inno.log';
end;

function BusinessLogPath(): String;
begin
  Result := DataDir() + '\install.log';
end;

procedure AppendLog(const Msg: String);
begin
  try
    ForceDirectories(DataDir());
    SaveStringToFile(InnoLogPath(),
      '[' + GetDateTimeString('yyyy-mm-dd hh:nn:ss', '-', ':') + '] [Inno] ' + Msg + #13#10, True);
  except
  end;
end;

procedure RotateLogs;
var
  p, prev: String;
begin
  p := InnoLogPath();
  prev := DataDir() + '\install-inno.prev.log';
  if FileExists(p) then begin
    CopyFile(p, prev, False);
    DeleteFile(p);
  end;
  p := BusinessLogPath();
  prev := DataDir() + '\install.prev.log';
  if FileExists(p) then begin
    CopyFile(p, prev, False);
    DeleteFile(p);
  end;
end;

// Convert both logs to UTF-8(BOM) once, after the last write. Failure leaves
// normalize-error.log behind so support can see why.
procedure NormalizeLogs;
var
  rc: Integer;
  ps, cmdFile, errFile, content: String;
begin
  try
    ps := ExpandConstant('{sys}\WindowsPowerShell\v1.0\powershell.exe');
    cmdFile := ExpandConstant('{tmp}\sentinel-normalize.cmd');
    errFile := DataDir() + '\normalize-error.log';
    // install.log is written by cmd echo + Sentinel.exe with SENTINEL_STDOUT_ENCODING=gbk,
    // so it is GBK during install. At uninstall the file already carries a UTF-8 BOM and
    // .NET's ReadAllText honours the BOM regardless of the requested encoding.
    content := '@echo off' + #13#10 +
      '"' + ps + '" -NoProfile -ExecutionPolicy Bypass -Command "foreach ($n in @(''install-inno.log'',''install.log'')) { $p=[IO.Path]::Combine($env:ProgramData,''Sentinel'',$n); if (Test-Path $p) { $t=[IO.File]::ReadAllText($p,[Text.Encoding]::GetEncoding(936)); [IO.File]::WriteAllText($p,$t,(New-Object Text.UTF8Encoding($true))) } }" 2>"' + errFile + '"' + #13#10 +
      'if errorlevel 1 (echo rc=%errorlevel%>>"' + errFile + '") else (del /q "' + errFile + '" 2>nul)' + #13#10;
    if SaveStringToFile(cmdFile, content, False) then begin
      if not Exec(cmdFile, '', '', SW_HIDE, ewWaitUntilTerminated, rc) then
        SaveStringToFile(errFile, 'exec-failed', False);
    end;
  except
  end;
end;

function SkipPostInstall(): Boolean;
var
  I: Integer;
begin
  Result := False;
  for I := 1 to ParamCount do
    if (CompareText(ParamStr(I), '/SKIPPOST') = 0) or
       (CompareText(ParamStr(I), '/SENTINELTESTSKIP') = 0) then Result := True;
end;

function KeepOwner(): Boolean;
begin
  Result := Pos('/KEEPOWNER', Uppercase(GetCmdTail)) > 0;
end;

function GetPrevVersion(): String;
var
  v: String;
begin
  v := '';
  RegQueryStringValue(HKLM, UninstallKey, 'DisplayVersion', v);
  Result := v;
end;

// Refuse to upgrade while armed: killing the core makes the watchdog lock the screen.
function IsArmed(): Boolean;
var
  raw: AnsiString;
  s: String;
  p: String;
begin
  Result := False;
  p := ExpandConstant('{localappdata}\Sentinel\state.json');
  if LoadStringFromFile(p, raw) then begin
    s := String(raw);
    StringChangeEx(s, ' ', '', True);
    StringChangeEx(s, #9, '', True);
    StringChangeEx(s, #13, '', True);
    StringChangeEx(s, #10, '', True);
    Result := Pos('"armed":true', s) > 0;
  end;
end;

procedure SnapshotUserData();
var
  base: String;
begin
  base := ExpandConstant('{localappdata}\Sentinel');
  if FileExists(base + '\state.json') then AppendLog('装前快照：state.json 存在')
  else AppendLog('装前快照：state.json 不存在（视作首次安装）');
  if FileExists(base + '\whitelist.json') then AppendLog('装前快照：whitelist.json 存在')
  else AppendLog('装前快照：whitelist.json 不存在');
  if DirExists(base + '\evidence') then AppendLog('装前快照：evidence 目录存在')
  else AppendLog('装前快照：evidence 目录不存在');
  if FileExists(base + '\sentinel_mail.json') then AppendLog('装前快照：邮箱配置存在')
  else AppendLog('装前快照：邮箱配置不存在');
  if DirExists(DataDir()) then AppendLog('装前快照：ProgramData\Sentinel 存在');
end;

// Ending a repeating task does not suspend its next trigger. Remember only tasks
// that were enabled, pause their triggers, then terminate existing instances.
function PauseScheduledTasks(): String;
var
  service, tasks, task: Variant;
  i, rc, count: Integer;
  name: String;
begin
  Result := '';
  try
    service := CreateOleObject('Schedule.Service');
    service.Connect();
    tasks := service.GetFolder('\').GetTasks(1);
    for i := 1 to tasks.Count do begin
      task := tasks.Item(i);
      name := task.Name;
      if ((name = 'SentinelCoreRunner') or (name = 'SentinelWatchdog') or
          (name = 'SentinelSecurityCollector') or (name = 'SentinelSystemGuard')) and
         task.Enabled then begin
        if not Exec(ExpandConstant('{sys}\schtasks.exe'),
                    '/change /tn "' + name + '" /disable', '', SW_HIDE, ewWaitUntilTerminated, rc) then
          rc := -1;
        AppendLog('暂停任务触发 ' + name + '：返回码=' + IntToStr(rc));
        if rc <> 0 then begin
          Result := '无法暂停后台任务 ' + name + '，请关闭其他安装程序后重试。';
          Exit;
        end;
        count := GetArrayLength(PausedTaskNames);
        SetArrayLength(PausedTaskNames, count + 1);
        PausedTaskNames[count] := name;
      end;
    end;
  except
    Result := '读取后台任务失败：' + GetExceptionMessage;
  end;
end;

procedure RestorePausedTasks();
var
  i, rc: Integer;
begin
  for i := 0 to GetArrayLength(PausedTaskNames) - 1 do begin
    Exec(ExpandConstant('{sys}\schtasks.exe'),
         '/change /tn "' + PausedTaskNames[i] + '" /enable', '', SW_HIDE, ewWaitUntilTerminated, rc);
    AppendLog('恢复任务触发 ' + PausedTaskNames[i] + '：返回码=' + IntToStr(rc));
  end;
  SetArrayLength(PausedTaskNames, 0);
end;

// All triggers are paused before this point, so they cannot race file copying.
procedure StopRunning();
var
  rc: Integer;
begin
  Exec(ExpandConstant('{sys}\schtasks.exe'), '/end /tn SentinelWatchdog', '', SW_HIDE, ewWaitUntilTerminated, rc);
  AppendLog('停止 SentinelWatchdog：返回码=' + IntToStr(rc));
  Exec(ExpandConstant('{sys}\schtasks.exe'), '/end /tn SentinelCoreRunner', '', SW_HIDE, ewWaitUntilTerminated, rc);
  AppendLog('停止 SentinelCoreRunner：返回码=' + IntToStr(rc));
  Exec(ExpandConstant('{sys}\schtasks.exe'), '/end /tn SentinelSystemGuard', '', SW_HIDE, ewWaitUntilTerminated, rc);
  AppendLog('停止 SentinelSystemGuard：返回码=' + IntToStr(rc));
  Exec(ExpandConstant('{sys}\schtasks.exe'), '/end /tn SentinelSecurityCollector', '', SW_HIDE, ewWaitUntilTerminated, rc);
  AppendLog('停止 SentinelSecurityCollector：返回码=' + IntToStr(rc));
  Exec(ExpandConstant('{sys}\taskkill.exe'), '/IM SentinelConsole.exe /F', '', SW_HIDE, ewWaitUntilTerminated, rc);
  AppendLog('结束控制台窗口：返回码=' + IntToStr(rc));
  Exec(ExpandConstant('{sys}\taskkill.exe'), '/IM SentinelTask.exe /F', '', SW_HIDE, ewWaitUntilTerminated, rc);
  AppendLog('结束核心/看门狗进程：返回码=' + IntToStr(rc));
  Sleep(1200);
end;

function RunLogged(const Exe, Params, Tag: String): Integer;
var
  rc: Integer;
  cmdFile: String;
  content: String;
begin
  cmdFile := ExpandConstant('{tmp}\sentinel-' + Tag + '.cmd');
  // Make the CLI emit GBK for this redirected run, so install.log stays single-encoding
  // (cmd echo + CLI output), which NormalizeLogs can convert 936 -> UTF-8 at the end.
  // Do NOT use chcp here: changing the code page mid-file breaks cmd's decoding of the
  // remaining lines when the migration path contains Chinese characters.
  content := '@echo off' + #13#10 +
    'set SENTINEL_STDOUT_ENCODING=gbk' + #13#10 +
    'echo [' + Tag + '] start>> "' + BusinessLogPath() + '"' + #13#10 +
    '"' + Exe + '" ' + Params + ' >> "' + BusinessLogPath() + '" 2>&1' + #13#10 +
    'set RC=%errorlevel%' + #13#10 +
    'echo [' + Tag + '] rc=%RC%>> "' + BusinessLogPath() + '"' + #13#10 +
    'exit /b %RC%' + #13#10;
  SaveStringToFile(cmdFile, content, False);
  if Exec(cmdFile, '', '', SW_HIDE, ewWaitUntilTerminated, rc) then
    Result := rc
  else
    Result := -1;
end;

// Optional: /SENTINELMIGRATE="<old script dir>" -> byte-copy config/whitelist/evidence.
function MigrationSource(): String;
begin
  Result := ExpandConstant('{param:SENTINELMIGRATE|}');
end;

var
  OptionsPage: TInputOptionWizardPage;

procedure InitializeWizard();
var Existing: Boolean;
begin
  Existing := FileExists(ExpandConstant('{localappdata}\Sentinel\sentinel_config.json')) or
              (MigrationSource() <> '') or KeepOwner();
  OptionsPage := CreateInputOptionPage(wpSelectTasks, '报警时允许哨兵做什么？',
    '安装会注册保护任务并开启登录失败审核。只有主动布防后才会警戒，报警时可锁定电脑。',
    '可按需勾选。图片保存在本机，启用邮件后可能作为附件发给所设的收件人。' + #13#10 +
    '相机需注册 SentinelCam 并信任它的签名证书。摄像头权限仍由 Windows 管理。' + #13#10 +
    '以后可在控制台的“设置”里更改。', False, False);
  if Existing then begin
    OptionsPage.SubCaptionLabel.Caption := '保留已有设置。请在控制台“设置”中检查截图、摄像头和关机选项。';
  end else begin
    OptionsPage.Add('报警时保存屏幕截图');
    OptionsPage.Add('报警时尝试拍照，允许安装相机组件和证书');
    OptionsPage.Add('多次登录失败后允许关机（可能丢失未保存的工作）');
  end;
end;

function WantsOption(Index: Integer): Boolean;
begin
  Result := False;
  if WizardSilent() or SkipPostInstall() or KeepOwner() then Exit;
  if OptionsPage.CheckListBox.Items.Count > Index then Result := OptionsPage.Values[Index];
end;

procedure SeedConfig;
var
  Params: String;
  Code: Integer;
begin
  if FileExists(ExpandConstant('{localappdata}\Sentinel\sentinel_config.json')) then Exit;
  Params := 'setup-options';
  if WantsOption(0) then Params := Params + ' --screen';
  if WantsOption(2) then Params := Params + ' --shutdown';
  Code := RunLogged(ExpandConstant('{app}\Sentinel.exe'), Params, 'options');
  if Code <> 0 then RaiseException('无法保存保护选项，请检查数据目录。');
end;

procedure WriteInstallationIdentity();
var
  identity, content, instancePath: String;
  previousIdentity: AnsiString;
  attempt: Integer;
begin
  // This belongs to the installation, not retained user data. Every completed
  // install (including the same version) requires a new code confirmation.
  identity := GetDateTimeString('yyyymmddhhnnss', '-', ':');
  // Native Inno primitives avoid DLL return-type conversion in Pascal Script.
  // The existing identity also distinguishes two installs within one second.
  instancePath := ExpandConstant('{app}\install-instance.json');
  LoadStringFromFile(instancePath, previousIdentity);
  attempt := 0;
  while Pos(identity, String(previousIdentity)) > 0 do begin
    attempt := attempt + 1;
    identity := GetDateTimeString('yyyymmddhhnnss', '-', ':') + '-' + IntToStr(attempt);
  end;
  content := '{"installation_id":"' + identity + '","version":"{#AppVersion}"}';
  if not SaveStringToFile(ExpandConstant('{app}\install-instance.json'), content, False) then
    RaiseException('无法保存安装状态，请重新运行安装程序。');
  AppendLog('已创建本次安装标识；首次启动需要完成口令设置');
end;

function SyncPrelogin(): Integer;
begin
  if not Exec(ExpandConstant('{app}\Sentinel.exe'), 'guard-install', '', SW_HIDE,
              ewWaitUntilTerminated, Result) then Result := -1;
  AppendLog('登录前策略同步返回码=' + IntToStr(Result));
  if (Result <> 0) and (Result <> 10) and (not WizardSilent()) then
    MsgBox('登录前保护未能同步。请使用原 Windows 账户撤防后，在“应答与关机设置”中重新同步。', mbInformation, MB_OK);
end;

procedure WriteInstallReport(rcMigrate, rcTasks, rcGuard, rcPolicy, rcCamera, rcDoctor: Integer);
var
  report: String;
begin
  try
    report := '{' + #13#10 +
      '  "product": "Sentinel",' + #13#10 +
      '  "version": "{#AppVersion}",' + #13#10 +
      '  "installed_at": "' + GetDateTimeString('yyyy-mm-dd hh:nn:ss', '-', ':') + '",' + #13#10 +
      '  "arch": "x64",' + #13#10 +
      '  "migrate_rc": ' + IntToStr(rcMigrate) + ',' + #13#10 +
      '  "tasks_rc": ' + IntToStr(rcTasks) + ',' + #13#10 +
      '  "guard_start_rc": ' + IntToStr(rcGuard) + ',' + #13#10 +
      '  "guard_policy_rc": ' + IntToStr(rcPolicy) + ',' + #13#10 +
      '  "camera_rc": ' + IntToStr(rcCamera) + ',' + #13#10 +
      '  "doctor_rc": ' + IntToStr(rcDoctor) + #13#10 +
      '}' + #13#10;
    ForceDirectories(DataDir());
    SaveStringToFile(DataDir() + '\install-report.json', report, False);
  except
  end;
end;

function InitializeSetup(): Boolean;
var
  prev: String;
begin
  Result := True;
  if SkipPostInstall() then Exit;
  if not IsAdminInstallMode() then begin
    Result := False;
    Exit;
  end;
  RotateLogs;
  AppendLog('===== 开始安装 版本 {#AppVersion} =====');
  if WizardSilent() then AppendLog('静默安装模式');
  prev := GetPrevVersion();
  if prev <> '' then AppendLog('检测到已安装版本：' + prev)
  else AppendLog('本机未安装过');
end;

// Runs after the user clicks Install and {app} is known. Read-only checks are
// allowed here; processes are stopped only right before the file copy.
function PrepareToInstall(var NeedsRestart: Boolean): String;
begin
  Result := '';
  if SkipPostInstall() then begin
    if FileExists(ExpandConstant('{app}\install-instance.json')) then
      Result := '隔离验证不能覆盖已安装的哨兵。';
    Exit;
  end;
  if KeepOwner() then begin
    if (GetPrevVersion() = '') or not FileExists(ExpandConstant('{app}\install-instance.json')) then begin
      Result := '原位维护仅适用于已安装的哨兵。';
      Exit;
    end;
  end else SnapshotUserData();
  if IsArmed() then begin
    Result := '保护已启用。请先在控制台解除保护再安装。' +
              '强行替换程序可能触发锁屏。';
    AppendLog('中止安装：检测到 armed=true');
    Exit;
  end;
  Result := PauseScheduledTasks();
  if Result <> '' then begin
    RestorePausedTasks();
    Exit;
  end;
  StopRunning();
end;

procedure DeinitializeSetup();
begin
  // Also restore original enabled triggers after cancellation or a copy error.
  if GetArrayLength(PausedTaskNames) > 0 then
    RestorePausedTasks();
end;

procedure CurStepChanged(CurStep: TSetupStep);
var
  src: String;
  rcMigrate, rcTasks, rcGuard, rcPolicy, rcCamera, rcDoctor: Integer;
begin
  if SkipPostInstall() then Exit;
  if CurStep = ssInstall then
    AppendLog('开始复制文件（用户数据目录不在复制范围内）');

  if CurStep <> ssPostInstall then Exit;

  if KeepOwner() then begin
    RestorePausedTasks();
    rcPolicy := SyncPrelogin();
    rcGuard := RunLogged(ExpandConstant('{sys}\schtasks.exe'),
                         '/run /tn SentinelSystemGuard', 'resume-system-guard');
    AppendLog('保留原任务、相机注册、安装标识与用户配置。守护恢复返回码=' + IntToStr(rcGuard));
    if rcGuard <> 0 then RaiseException('系统守护未能恢复，请检查安装日志。');
    Exit;
  end;

  AppendLog('文件复制完成，开始配置');
  WizardForm.StatusLabel.Caption := '正在迁移数据并注册计划任务…';
  WizardForm.ProgressGauge.Style := npbstMarquee;

  // Migration MUST run before SeedConfig: seeding creates a default config first, which
  // makes migrate skip the real one (it refuses to overwrite existing files).
  rcMigrate := 0;
  src := MigrationSource();
  if src <> '' then begin
    AppendLog('开始迁移旧数据：' + src);
    rcMigrate := RunLogged(ExpandConstant('{app}\Sentinel.exe'),
                           'migrate --from "' + src + '"', 'migrate');
    AppendLog('迁移返回码=' + IntToStr(rcMigrate));
  end else begin
    AppendLog('未指定 /SENTINELMIGRATE，跳过数据迁移');
  end;

  SeedConfig;
  rcCamera := 0;
  if WantsOption(1) then begin
    rcCamera := RunLogged(ExpandConstant('{app}\Sentinel.exe'), 'photo-option capture_webcam on', 'camera');
    if (rcCamera = 0) and not WizardSilent() then
      MsgBox('相机组件已注册。请在 Windows 相机隐私设置中检查权限。可从哨兵控制台的“设置”打开该页面。', mbInformation, MB_OK);
  end;

  rcTasks := RunLogged(ExpandConstant('{app}\Sentinel.exe'),
                       'install-tasks --elevated --system', 'register-tasks');
  AppendLog('任务注册返回码=' + IntToStr(rcTasks));
  RestorePausedTasks();

  rcPolicy := -1;
  if rcTasks = 0 then rcPolicy := SyncPrelogin();

  // Re-registering a boot-only task does not start it during an upgrade.
  // Restore the SYSTEM guard stopped above through its existing task principal.
  rcGuard := -1;
  if rcTasks = 0 then
    rcGuard := RunLogged(ExpandConstant('{sys}\schtasks.exe'),
                         '/run /tn SentinelSystemGuard', 'start-system-guard');
  AppendLog('恢复系统守护返回码=' + IntToStr(rcGuard));

  rcDoctor := RunLogged(ExpandConstant('{app}\Sentinel.exe'), 'doctor', 'doctor');
  AppendLog('doctor 返回码=' + IntToStr(rcDoctor));

  WriteInstallReport(rcMigrate, rcTasks, rcGuard, rcPolicy, rcCamera, rcDoctor);
  if (rcTasks <> 0) or (rcGuard <> 0) or (rcDoctor <> 0) or (rcCamera <> 0) then begin
    AppendLog('文件安装完成，部分组件未通过检查。请查看 install-report.json。');
    if not WizardSilent() then
      MsgBox('文件已安装，部分组件未通过检查。请查看 ProgramData 下 Sentinel 目录的 install-report.json。', mbInformation, MB_OK);
  end;
  WriteInstallationIdentity();
  NormalizeLogs;
end;

procedure CurUninstallStepChanged(CurStep: TUninstallStep);
var
  userData, progData: String;
begin
  if CurStep = usPostUninstall then begin
    NormalizeLogs;
    userData := ExpandConstant('{localappdata}\Sentinel');
    progData := DataDir();
    if (DirExists(userData) or DirExists(progData)) and (not UninstallSilent) then begin
      if MsgBox('是否同时删除本机的哨兵数据？' + #13#10#13#10 +
                userData + #13#10 + progData + #13#10#13#10 +
                '选择“否”将保留状态、白名单、证据、邮箱设置与特权日志，便于重装后继续使用。',
                mbConfirmation, MB_YESNO) = IDYES then begin
        DelTree(userData, True, True, True);
        DelTree(progData, True, True, True);
      end;
    end;
  end;
end;
