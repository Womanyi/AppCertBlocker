; AppCertBlocker Inno Setup 安装脚本（Inno Setup 6.4.x）
; 构建前请先执行：dotnet build src\AppCertBlocker\AppCertBlocker.csproj -c Release

#define MyAppName "AppCertBlocker"
#define MyAppVersion "1.0.4"
#define MyAppPublisher "ManYi (LuLu)"
#define MyAppURL "https://github.com/Womanyi/AppCertBlocker"
#define MyAppExeName "AppCertBlocker.exe"

[Setup]
AppId={{B9E8A7B1-3C4D-4F2A-9E61-7D5C8B2A4F10}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppVerName={#MyAppName} {#MyAppVersion}
AppPublisher={#MyAppPublisher}
AppPublisherURL={#MyAppURL}
AppSupportURL={#MyAppURL}
AppUpdatesURL={#MyAppURL}/releases
DefaultDirName={autopf}\{#MyAppName}
DefaultGroupName={#MyAppName}
DisableProgramGroupPage=yes
PrivilegesRequired=admin
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
OutputDir=..\build
OutputBaseFilename=AppCertBlocker-Setup-{#MyAppVersion}
SetupIconFile=..\src\AppCertBlocker\Resources\app.ico
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
CloseApplications=yes
UninstallDisplayIcon={app}\{#MyAppExeName}
UninstallDisplayName={#MyAppName} {#MyAppVersion}
LicenseFile=..\src\AppCertBlocker\Resources\Agreement.txt
ShowLanguageDialog=no
VersionInfoVersion=1.0.4.0
VersionInfoCompany={#MyAppPublisher}
VersionInfoDescription=应用与证书黑名单管理器 安装程序
VersionInfoProductName={#MyAppName}

[Languages]
Name: "chinesesimplified"; MessagesFile: "compiler:Languages\ChineseSimplified.isl"

[Tasks]
Name: "desktopicon"; Description: "创建桌面快捷方式"; GroupDescription: "附加任务："; Flags: unchecked

[Files]
Source: "..\src\AppCertBlocker\bin\Release\net472\AppCertBlocker.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\README.md"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\LICENSE"; DestDir: "{app}\docs"; Flags: ignoreversion
Source: "..\docs\用户协议与免责声明.md"; DestDir: "{app}\docs"; Flags: ignoreversion

[Icons]
Name: "{group}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"
Name: "{group}\用户协议与免责声明"; Filename: "{app}\docs\用户协议与免责声明.md"
Name: "{group}\卸载 {#MyAppName}"; Filename: "{uninstallexe}"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; Tasks: desktopicon

[Run]
Filename: "{app}\{#MyAppExeName}"; Parameters: "--install-service"; Flags: runhidden waituntilterminated; StatusMsg: "正在安装并启动后台守护服务…"
Filename: "{app}\{#MyAppExeName}"; Description: "启动 {#MyAppName}"; Flags: nowait postinstall skipifsilent

[UninstallDelete]
Type: filesandordirs; Name: "{commonappdata}\AppCertBlocker"

[Code]
procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  ResultCode: Integer;
begin
  if CurUninstallStep = usUninstall then
  begin
    // 卸载前先解除系统策略、移除本软件写入的证书与开机自启项
    if FileExists(ExpandConstant('{app}\AppCertBlocker.exe')) then
      Exec(ExpandConstant('{app}\AppCertBlocker.exe'), '--cleanup-policy', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  end;
end;

procedure CurStepChanged(CurStep: TSetupStep);
var
  ResultCode: Integer;
begin
  if CurStep = ssInstall then
  begin
    // 升级/覆盖安装前先停止旧的守护服务，避免可执行文件被占用
    Exec('sc.exe', 'stop AppCertBlockerSvc', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
    Exec('sc.exe', 'stop AppCertBlockerWatchdog', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  end;
end;
