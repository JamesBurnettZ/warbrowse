; warbrowse Windows installer (Inno Setup 6.3+).
;
; Built by scripts/build-windows.ps1 after windeployqt has filled the
; package folder:
;   iscc /DAppVersion=2.0.0 /DSourceDir=<package folder> installer\warbrowse.iss
;
; Installs for the current user without administrator rights by default;
; the first page offers "Install for all users" (needs administrator).

#ifndef AppVersion
  #define AppVersion "0.0.0"
#endif
#ifndef SourceDir
  #error Pass /DSourceDir=<folder with warbrowse.exe and its Qt files>
#endif
#ifndef OutputDir
  #define OutputDir "..\dist"
#endif

[Setup]
; Never change AppId: Windows uses it to find and upgrade the installed app.
AppId={{6F0E2C4B-8D3A-4E7F-9B21-5C8A1D3E7F40}
AppName=warbrowse
AppVersion={#AppVersion}
AppVerName=warbrowse {#AppVersion}
AppPublisher=James Burnett
AppPublisherURL=https://github.com/JamesBurnettZ/warbrowse
AppSupportURL=https://github.com/JamesBurnettZ/warbrowse/issues
DefaultDirName={autopf}\warbrowse
DefaultGroupName=warbrowse
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=dialog
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0
OutputDir={#OutputDir}
OutputBaseFilename=warbrowse-{#AppVersion}-windows-x64-setup
SetupIconFile=..\data\warbrowse.ico
UninstallDisplayIcon={app}\warbrowse.exe
UninstallDisplayName=warbrowse
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
CloseApplications=yes

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked

[Files]
Source: "{#SourceDir}\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{autoprograms}\warbrowse"; Filename: "{app}\warbrowse.exe"; Comment: "Research browser that shows trackers and where a page sends your data"
Name: "{autodesktop}\warbrowse"; Filename: "{app}\warbrowse.exe"; Tasks: desktopicon

[Run]
Filename: "{app}\warbrowse.exe"; Description: "{cm:LaunchProgram,warbrowse}"; Flags: nowait postinstall skipifsilent
