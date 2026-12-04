#define MyAppName "Tornex VPN"
#define MyAppVersion "2.0.2"
#define MyAppPublisher "Tornex"
#define MyAppExeName "TornexVPN.exe"

[Setup]
AppId={{A3D12D89-6F0A-48DA-9E31-91A00D5E4E12}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppPublisher={#MyAppPublisher}
DefaultDirName={autopf}\Tornex VPN
DefaultGroupName=Tornex VPN
DisableProgramGroupPage=yes
OutputDir=dist
OutputBaseFilename=TornexVPN-Setup-{#MyAppVersion}
SetupIconFile=src\TornexVPN.Desktop\Assets\tornex.ico
UninstallDisplayIcon={app}\{#MyAppExeName}
PrivilegesRequired=admin
ArchitecturesInstallIn64BitMode=x64
ArchitecturesAllowed=x64
Compression=lzma2/ultra64
SolidCompression=yes
WizardStyle=modern
CloseApplications=yes
RestartApplications=no
Uninstallable=yes

[Languages]
Name: "russian"; MessagesFile: "compiler:Languages\Russian.isl"

[Tasks]
Name: "desktopicon"; Description: "Создать ярлык на рабочем столе"; GroupDescription: "Дополнительные значки:"; Flags: unchecked
Name: "autostart"; Description: "Запускать Tornex вместе с Windows"; GroupDescription: "Дополнительные параметры:"; Flags: unchecked

[Files]
Source: "publish\win-x64\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{group}\Tornex VPN"; Filename: "{app}\{#MyAppExeName}"
Name: "{autodesktop}\Tornex VPN"; Filename: "{app}\{#MyAppExeName}"; Tasks: desktopicon

[Run]
; Register the optional elevated logon task before offering to launch the UI.
Filename: "{app}\{#MyAppExeName}"; Parameters: "--register-startup --silent"; Tasks: autostart; Flags: runhidden waituntilterminated
Filename: "{app}\{#MyAppExeName}"; Description: "Запустить Tornex VPN"; Flags: nowait postinstall skipifsilent

[UninstallRun]
; Persistent WFP filters and the scheduled task otherwise survive app removal.
Filename: "{app}\{#MyAppExeName}"; Parameters: "--disable-killswitch --silent"; Flags: runhidden waituntilterminated; RunOnceId: "TornexDisableWfpKillSwitch"
Filename: "{app}\{#MyAppExeName}"; Parameters: "--unregister-startup --silent"; Flags: runhidden waituntilterminated; RunOnceId: "TornexRemoveStartupTask"

[Code]
function InitializeSetup(): Boolean;
begin
  Result := True;
  if IsWin64 = False then
  begin
    MsgBox('Tornex VPN 2.0.2 требует 64-разрядную Windows.', mbCriticalError, MB_OK);
    Result := False;
  end;
end;
