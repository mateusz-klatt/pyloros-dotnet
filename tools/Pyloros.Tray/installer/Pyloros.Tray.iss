#ifndef PackageVersion
  #error PackageVersion must be supplied by the packaging script.
#endif

#ifndef SetupIconPath
  #define SetupIconPath "..\pyloros.ico"
#endif

#ifdef Preview
  #define ProductName "Pyloros Tray Preview"
  #define ProductId "{{29E04DFF-ADE9-4FA7-BB6C-7FC536FC44E9}"
#else
  #define ProductName "Pyloros Tray"
  #define ProductId "{{9AC52A95-DA33-476D-8F8F-976E9D05508B}"
#endif

[Setup]
AppId={#ProductId}
AppName={#ProductName}
AppVersion={#PackageVersion}
AppPublisher=Pyloros
AppMutex=Local\PylorosTray
ArchitecturesAllowed=x64os
ArchitecturesInstallIn64BitMode=x64os
DefaultDirName={commonpf}\{#ProductName}
DisableDirPage=yes
DisableProgramGroupPage=yes
UsePreviousAppDir=no
PrivilegesRequired=admin
SetupIconFile={#SetupIconPath}
UninstallDisplayIcon={app}\Pyloros.Tray.exe
OutputDir=out
#ifdef Preview
OutputBaseFilename=Pyloros.Tray-{#PackageVersion}-win-x64-preview-setup
#else
OutputBaseFilename=Pyloros.Tray-{#PackageVersion}-win-x64-setup
#endif
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
#ifdef SignUninstaller
; Without a SignTool, Inno Setup writes the uninstaller here to be signed
; separately, stops, and uses the signed copy in the next run.
SignedUninstaller=yes
SignedUninstallerDir=uninstaller
#endif

[Files]
Source: "payload\*"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{commonprograms}\{#ProductName}"; Filename: "{app}\Pyloros.Tray.exe"; WorkingDir: "{app}"

[Code]
function PrepareToInstall(var NeedsRestart: Boolean): String;
begin
  Result := '';
  if CompareText(RemoveBackslashUnlessRoot(ExpandConstant('{app}')),
      ExpandConstant('{commonpf}\{#ProductName}')) <> 0 then
    Result := 'Install this application in its default Program Files directory.';
end;
