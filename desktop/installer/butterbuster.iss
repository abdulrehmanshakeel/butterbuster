; ButterBuster Desktop Windows x64 Installer (LZMA2/ultra64 solid compression)

#ifndef AppVersion
  #define AppVersion "1.0.0"
#endif

#ifndef StagingDir
  #define StagingDir "..\..\dist\staging"
#endif

#ifndef OutputDir
  #define OutputDir "..\..\dist"
#endif

[Setup]
AppId={{8F54A3E2-4C2B-4E19-9D7A-1B3C5E7F9012}
AppName=ButterBuster
AppVersion={#AppVersion}
AppVerName=ButterBuster {#AppVersion}
AppPublisher=ButterBuster
AppPublisherURL=https://github.com/ButterBuster
DefaultDirName={localappdata}\Programs\ButterBuster
DefaultGroupName=ButterBuster
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=dialog commandline
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
Compression=lzma2/ultra64
SolidCompression=yes
LZMAUseSeparateProcess=yes
SetupIconFile=..\..\assets\branding\butterbuster.ico
UninstallDisplayIcon={app}\butterbuster-desktop.exe
OutputDir={#OutputDir}
OutputBaseFilename=ButterBuster-Setup-{#AppVersion}-x64
WizardStyle=modern
#ifdef SignToolCmd
SignTool=signtool {#SignToolCmd}
SignedUninstaller=yes
#endif

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"

[Files]
Source: "{#StagingDir}\*"; DestDir: "{app}"; Excludes: "*.pdb,*.d,*.lib,*.exp,*.map"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{autoprograms}\ButterBuster"; Filename: "{app}\butterbuster-desktop.exe"; WorkingDir: "{app}"; IconFilename: "{app}\butterbuster-desktop.exe"
Name: "{autodesktop}\ButterBuster"; Filename: "{app}\butterbuster-desktop.exe"; Tasks: desktopicon; WorkingDir: "{app}"; IconFilename: "{app}\butterbuster-desktop.exe"

[Run]
Filename: "{app}\butterbuster-desktop.exe"; Description: "{cm:LaunchProgram,ButterBuster}"; Flags: nowait postinstall skipifsilent

[UninstallDelete]
Type: filesandordirs; Name: "{app}\runtime"
Type: filesandordirs; Name: "{app}\distribution"
