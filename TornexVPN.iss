#ifndef MyAppVersion
  #define MyAppVersion "1.1.1"
#endif
#define MyAppName "Tornex VPN"
#define MyAppPublisher "Tornex"
#define MyAppExeName "TornexVPN.exe"

[Setup]
AppId={{A3D12D89-6F0A-48DA-9E31-91A00D5E4E12}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppVerName={#MyAppName} {#MyAppVersion}
AppPublisher={#MyAppPublisher}
DefaultDirName={autopf}\Tornex VPN
DefaultGroupName=Tornex VPN
DisableProgramGroupPage=yes
UninstallDisplayName={#MyAppName}
UninstallDisplayIcon={app}\{#MyAppExeName}
SetupIconFile=src\Assets\tornex.ico
OutputDir=dist
OutputBaseFilename=TornexVPN-Setup-{#MyAppVersion}
PrivilegesRequired=admin
ArchitecturesInstallIn64BitMode=x64compatible
ArchitecturesAllowed=x64compatible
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

[Files]
; Package the exact output produced by build-release.ps1. PDB files are debug symbols, not runtime dependencies.
Source: "artifacts\win-x64\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs; Excludes: "*.pdb"

[Icons]
Name: "{group}\Tornex VPN"; Filename: "{app}\{#MyAppExeName}"; WorkingDir: "{app}"
Name: "{autodesktop}\Tornex VPN"; Filename: "{app}\{#MyAppExeName}"; WorkingDir: "{app}"; Tasks: desktopicon

[Run]
Filename: "{app}\{#MyAppExeName}"; Description: "Запустить Tornex VPN"; Flags: nowait postinstall skipifsilent runascurrentuser

[Code]
function InitializeSetup(): Boolean;
begin
  Result := True;
  if not IsWin64 then
  begin
    MsgBox('Tornex VPN требует 64-разрядную Windows 10/11.', mbCriticalError, MB_OK);
    Result := False;
  end;
end;
