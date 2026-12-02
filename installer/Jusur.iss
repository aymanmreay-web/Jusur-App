; Jusur installer (clean edition).
; One executable product: Jusur.exe hosts the UI, the proxy engine, the
; guard, the firewall lock and the redirector deployment. This script
; installs it, registers ONE logon task (Jusur-App, highest privileges),
; and removes every trace of any previous Jusur generation (old tasks,
; old program files, old companion proxy) so the machine ends with
; exactly this product and nothing else.
; Build via installer\build-setup.ps1, which compiles build\Jusur.exe and
; build\hook\*.dll first, then calls ISCC on this file.

#define MyAppName "Jusur"
#define MyAppVersion "1.0.5"
#define MyAppPublisher "م. أيمن مريعي"
#define MyAppExeName "Jusur.exe"

[Setup]
AppId={{B7E4C1A2-5D3F-4E8A-9C6B-1A2D3E4F5A6B}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppVerName=Jusur {#MyAppVersion}
AppPublisher={#MyAppPublisher}
AppCopyright=© 2026 م. أيمن مريعي — By Eng. Ayman Mreay
VersionInfoVersion={#MyAppVersion}
VersionInfoCompany={#MyAppPublisher}
VersionInfoDescription=Jusur — Secure Connection. Direct Route
DefaultDirName={autopf}\Jusur
DefaultGroupName=Jusur
DisableProgramGroupPage=yes
PrivilegesRequired=admin
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
OutputDir=..\dist
OutputBaseFilename=Jusur-Setup-1.0.5
SetupIconFile=..\assets\icons\jusur-app.ico
UninstallDisplayIcon={app}\{#MyAppExeName}
UninstallDisplayName=Jusur {#MyAppVersion}
WizardStyle=modern
ShowLanguageDialog=auto
CloseApplications=yes
AppMutex=Global\Jusur.App,Global\Jusur.Engine
Compression=lzma2
SolidCompression=yes

[Languages]
Name: "arabic"; MessagesFile: "compiler:Languages\Arabic.isl"
Name: "en"; MessagesFile: "compiler:Default.isl"

[Messages]
arabic.WelcomeLabel2=جسور — اتصال آمن، ومسار مباشر%nSecure Connection. Direct Route%n%nسيثبّت هذا المعالج جسور على جهازك، ويسجّل مهمة تشغيله بصلاحيات المسؤول، ويزيل أي نسخة سابقة نهائياً.
en.WelcomeLabel2=Jusur - Secure Connection. Direct Route%n%nThis wizard installs Jusur, registers its startup task with administrator rights, and permanently removes any previous version.

[CustomMessages]
arabic.Tagline=جسور — اتصال آمن، ومسار مباشر
en.Tagline=Secure Connection. Direct Route
arabic.LaunchApp=تشغيل جسور الآن
en.LaunchApp=Launch Jusur now
arabic.DesktopIcon=إنشاء اختصار على سطح المكتب
en.DesktopIcon=Create a desktop shortcut
arabic.Registering=جارٍ تسجيل مهمة تشغيل جسور...
en.Registering=Registering the Jusur startup task...
arabic.TaskFailed=تعذّر تسجيل مهمة تشغيل جسور التلقائي. يمكنك تشغيل جسور يدوياً من قائمة ابدأ، أو إعادة التثبيت.
en.TaskFailed=The Jusur automatic startup task could not be registered. You can start Jusur manually from the Start menu, or reinstall.
arabic.DataDeleteQuestion=هل تريد أيضاً حذف بيانات جسور نهائياً؟%n(الأحداث والسجلات والإعدادات في %ProgramData%\Jusur)%n%nنعم = حذف البيانات أيضاً. لا = إبقاء البيانات.
en.DataDeleteQuestion=Also permanently delete the Jusur data?%n(events, logs and settings in %ProgramData%\Jusur)%n%nYes = delete the data too. No = keep the data.

[Tasks]
Name: "desktopicon"; Description: "{cm:DesktopIcon}"; Flags: unchecked

[InstallDelete]
; Previous-generation program layout (script-based tree). The clean
; product installs only Jusur.exe + hook\, so everything below is
; removed before the new files are copied.
Type: filesandordirs; Name: "{app}\src"
Type: filesandordirs; Name: "{app}\config"
Type: filesandordirs; Name: "{app}\scripts"
Type: filesandordirs; Name: "{app}\assets"
Type: files; Name: "{app}\*.ps1"
Type: files; Name: "{app}\JusurProxy.exe"
; Leftover companion-proxy folder from before Jusur became self-contained
; (its settings file is backed up by the code section first).
Type: filesandordirs; Name: "C:\CCProxy"

[Files]
Source: "..\build\{#MyAppExeName}"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\build\hook\JusurHook64.dll"; DestDir: "{app}\hook"; Flags: ignoreversion
Source: "..\build\hook\JusurHook32.dll"; DestDir: "{app}\hook"; Flags: ignoreversion
; Runtime brand assets the app loads from next to the exe (tray state
; icons, window icon, Arabic fonts). The app degrades gracefully without
; them, but the approved look needs them in place.
Source: "..\assets\icons\jusur-app.ico"; DestDir: "{app}\assets\icons"; Flags: ignoreversion
Source: "..\assets\icons\jusur-tray-ok.ico"; DestDir: "{app}\assets\icons"; Flags: ignoreversion
Source: "..\assets\icons\jusur-tray-wait.ico"; DestDir: "{app}\assets\icons"; Flags: ignoreversion
Source: "..\assets\icons\jusur-tray-fault.ico"; DestDir: "{app}\assets\icons"; Flags: ignoreversion
Source: "..\assets\icons\jusur-tray-idle.ico"; DestDir: "{app}\assets\icons"; Flags: ignoreversion
Source: "..\assets\fonts\Cairo.ttf"; DestDir: "{app}\assets\fonts"; Flags: ignoreversion
Source: "..\assets\fonts\Tajawal-Regular.ttf"; DestDir: "{app}\assets\fonts"; Flags: ignoreversion
Source: "..\assets\fonts\Tajawal-Bold.ttf"; DestDir: "{app}\assets\fonts"; Flags: ignoreversion
Source: "..\README.md"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\CHANGELOG.md"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{group}\Jusur"; Filename: "{app}\{#MyAppExeName}"; WorkingDir: "{app}"; Comment: "{cm:Tagline}"
Name: "{group}\{cm:UninstallProgram,Jusur}"; Filename: "{uninstallexe}"
Name: "{autodesktop}\Jusur"; Filename: "{app}\{#MyAppExeName}"; WorkingDir: "{app}"; Comment: "{cm:Tagline}"; Tasks: desktopicon

[Run]
Filename: "{app}\{#MyAppExeName}"; Description: "{cm:LaunchApp}"; Flags: postinstall nowait skipifsilent unchecked

[UninstallRun]
Filename: "{app}\{#MyAppExeName}"; Parameters: "--remove-locks"; Flags: waituntilterminated runhidden; RunOnceId: "JusurRemoveLocks"
Filename: "{sys}\schtasks.exe"; Parameters: "/Delete /TN ""Jusur-App"" /F"; Flags: waituntilterminated runhidden; RunOnceId: "JusurDeleteTask"

[UninstallDelete]
Type: filesandordirs; Name: "{app}\hook"
Type: filesandordirs; Name: "{app}\assets"
Type: dirifempty; Name: "{app}"

[Code]
var
  DeleteData: Boolean;

procedure ExecQuiet(const FileName, Params: String);
var
  ResultCode: Integer;
begin
  Exec(FileName, Params, '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
end;

// Stop and delete every scheduled task of any Jusur generation, stop a
// running old companion proxy, and preserve the one settings file of the
// leftover companion folder before InstallDelete removes that folder.
function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  BackupDir: String;
begin
  Result := '';
  ExecQuiet(ExpandConstant('{sys}\schtasks.exe'), '/End /TN "Jusur-App"');
  ExecQuiet(ExpandConstant('{sys}\schtasks.exe'), '/Delete /TN "Jusur-App" /F');
  ExecQuiet(ExpandConstant('{sys}\schtasks.exe'), '/End /TN "Jusur-Proxy"');
  ExecQuiet(ExpandConstant('{sys}\schtasks.exe'), '/Delete /TN "Jusur-Proxy" /F');
  ExecQuiet(ExpandConstant('{sys}\taskkill.exe'), '/F /IM JusurProxy.exe');
  if FileExists('C:\CCProxy\CCProxy.ini') then
  begin
    BackupDir := ExpandConstant('{commonappdata}\Jusur\legacy-backup');
    ForceDirectories(BackupDir);
    FileCopy('C:\CCProxy\CCProxy.ini', BackupDir + '\CCProxy.ini', False);
  end;
end;

// Register the single startup task for this product. Runs after the
// files are in place; a failure is reported, never hidden.
procedure CurStepChanged(CurStep: TSetupStep);
var
  ResultCode: Integer;
  Params: String;
begin
  if CurStep = ssPostInstall then
  begin
    Params := '/Create /TN "Jusur-App" /TR "\"' + ExpandConstant('{app}\{#MyAppExeName}') + '\"" /SC ONLOGON /RL HIGHEST /F';
    if not Exec(ExpandConstant('{sys}\schtasks.exe'), Params, '', SW_HIDE, ewWaitUntilTerminated, ResultCode) or (ResultCode <> 0) then
      MsgBox(CustomMessage('TaskFailed'), mbError, MB_OK);
  end;
end;

function InitializeUninstall(): Boolean;
begin
  Result := True;
  DeleteData := MsgBox(CustomMessage('DataDeleteQuestion'), mbConfirmation, MB_YESNO) = IDYES;
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
begin
  if (CurUninstallStep = usPostUninstall) and DeleteData then
    DelTree(ExpandConstant('{commonappdata}\Jusur'), True, True, True);
end;
