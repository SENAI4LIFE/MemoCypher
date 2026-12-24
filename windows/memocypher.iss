; Makes the installer for Windows out of dist\MemoCypher, which memocypher.spec builds.
; It installs for the user who runs it, so it needs no administrator. Neither an update nor
; the removal touches the settings and key files in the .memocypher folder of the user.

#define Program "..\dist\MemoCypher"
#define Build "..\build\memocypher"
#define Version GetStringFileInfo(Program + "\memocypher-gui.exe", "ProductVersion")
#define Url "https://github.com/SENAI4LIFE/MemoCypher"
#define FileClass "MemoCypher.EncryptedFile"

[Setup]
AppId={{4339C73D-1324-4814-BCF1-B68241A76B50}
AppName=MemoCypher
AppVersion={#Version}
AppPublisher=SENAI4LIFE
AppPublisherURL={#Url}
AppSupportURL={#Url}/issues
PrivilegesRequired=lowest
MinVersion=10.0
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
DefaultDirName={autopf}\MemoCypher
DisableProgramGroupPage=yes
ShowLanguageDialog=auto
WizardStyle=modern dynamic
ChangesAssociations=yes
SetupIconFile={#Build}\memocypher.ico
WizardSmallImageFile=..\memocypher\gui\assets\memocypher-256.png
UninstallDisplayIcon={app}\memocypher-gui.exe
UninstallDisplayName=MemoCypher
OutputDir=..\dist
OutputBaseFilename=memocypher-{#Version}-setup
VersionInfoVersion={#Version}
SolidCompression=yes

[Languages]
Name: "en"; MessagesFile: "compiler:Default.isl"
Name: "pt"; MessagesFile: "compiler:Languages\BrazilianPortuguese.isl"

[CustomMessages]
en.EncryptedFile=Encrypted file
pt.EncryptedFile=Arquivo criptografado

[Tasks]
Name: "desktop"; Description: "{cm:CreateDesktopIcon}"; Flags: unchecked

; An update must not leave libraries of the version before beside its own.
[InstallDelete]
Type: filesandordirs; Name: "{app}\_internal"

[Files]
Source: "{#Program}\*"; DestDir: "{app}"; Flags: recursesubdirs ignoreversion
Source: "{#Build}\licenses.txt"; DestDir: "{app}"

; The program lists the folder that it starts in.
[Icons]
Name: "{autoprograms}\MemoCypher"; Filename: "{app}\memocypher-gui.exe"; WorkingDir: "{userdocs}"
Name: "{autodesktop}\MemoCypher"; Filename: "{app}\memocypher-gui.exe"; WorkingDir: "{userdocs}"; Tasks: desktop

; Offers the program for both kinds of files, and takes none away from another program.
[Registry]
Root: HKA; Subkey: "Software\Classes\.age"; Flags: uninsdeletekeyifempty
Root: HKA; Subkey: "Software\Classes\.age\OpenWithProgids"; ValueType: string; ValueName: "{#FileClass}"; ValueData: ""; Flags: uninsdeletevalue uninsdeletekeyifempty
Root: HKA; Subkey: "Software\Classes\.mcz"; Flags: uninsdeletekeyifempty
Root: HKA; Subkey: "Software\Classes\.mcz\OpenWithProgids"; ValueType: string; ValueName: "{#FileClass}"; ValueData: ""; Flags: uninsdeletevalue uninsdeletekeyifempty
Root: HKA; Subkey: "Software\Classes\{#FileClass}"; ValueType: string; ValueData: "{cm:EncryptedFile}"; Flags: uninsdeletekey
Root: HKA; Subkey: "Software\Classes\{#FileClass}\DefaultIcon"; ValueType: string; ValueData: "{app}\memocypher-gui.exe,0"
Root: HKA; Subkey: "Software\Classes\{#FileClass}\shell\open\command"; ValueType: string; ValueData: """{app}\memocypher-gui.exe"" ""%1"""

[Run]
Filename: "{app}\memocypher-gui.exe"; WorkingDir: "{userdocs}"; Description: "{cm:LaunchProgram,MemoCypher}"; Flags: nowait postinstall skipifsilent
