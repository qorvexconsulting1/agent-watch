; Inno Setup script. Installs for the current user, so no admin prompt.
[Setup]
AppId={{6E0B8B0C-51B3-4B0C-9C55-7A0E2D2F4A11}
AppName=Agent Watch
AppVersion={#AppVersion}
AppPublisher=Qorvex Consulting
AppPublisherURL=https://qorvexconsulting.com
AppSupportURL=https://github.com/qorvexconsulting1/agent-watch/issues
DefaultDirName={autopf}\Agent Watch
DefaultGroupName=Agent Watch
PrivilegesRequired=lowest
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
DisableProgramGroupPage=yes
LicenseFile=..\LICENSE
InfoBeforeFile=..\DISCLAIMER.txt
SetupIconFile=..\agentwatch.ico
UninstallDisplayIcon={app}\AgentWatch.exe
OutputDir=..\out
OutputBaseFilename=AgentWatch-Setup-Windows
Compression=lzma2
SolidCompression=yes
CloseApplications=force
RestartApplications=no

[Files]
Source: "..\dist\AgentWatch\*"; DestDir: "{app}"; Flags: recursesubdirs ignoreversion

[Code]
// An older Agent Watch left running would keep showing instead of the new one.
function PrepareToInstall(var NeedsRestart: Boolean): String;
var Code: Integer;
begin
  Exec(ExpandConstant('{sys}\taskkill.exe'), '/F /IM AgentWatch.exe', '', SW_HIDE, ewWaitUntilTerminated, Code);
  Result := '';
end;

[Tasks]
Name: desktopicon; Description: "Create a desktop shortcut"

[Icons]
Name: "{autoprograms}\Agent Watch"; Filename: "{app}\AgentWatch.exe"
Name: "{autodesktop}\Agent Watch"; Filename: "{app}\AgentWatch.exe"; Tasks: desktopicon

[Run]
Filename: "{app}\AgentWatch.exe"; Description: "Open Agent Watch"; Flags: nowait postinstall skipifsilent
