; Per-user Inno Setup 6 installer script for HubNeuro Desktop (Windows x64).
; Installs without administrator privileges into %LOCALAPPDATA%\Programs\HubNeuro.
;
; Example CI invocation (after optional SignPath signing of binaries):
;   iscc /DAppVersion=0.1.0 /DSourceDir=..\..\dist /DOutputDir=..\..\dist packaging\windows\hubneuro-desktop.iss

#ifndef AppVersion
  #define AppVersion "0.1.0"
#endif

#ifndef SourceDir
  #define SourceDir "..\..\target\release"
#endif

#ifndef OutputDir
  #define OutputDir "..\..\dist"
#endif

#define AppName "HubNeuro Desktop"
#define AppExeName "hubneuro-app.exe"
#define CliExeName "hub.exe"
#define AppPublisher "HubNeuro"
#define AppId "{{6B4E9A2F-4F7D-4C2B-9A35-5A7C2D18F0B4}"

[Setup]
AppId={#AppId}
AppName={#AppName}
AppVersion={#AppVersion}
AppVerName={#AppName} {#AppVersion}
AppPublisher={#AppPublisher}
DefaultDirName={localappdata}\Programs\HubNeuro
DefaultGroupName={#AppName}
DisableProgramGroupPage=yes
LicenseFile=..\..\LICENSE
OutputDir={#OutputDir}
OutputBaseFilename=HubNeuro-Desktop-{#AppVersion}-setup-x64
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=dialog
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
ChangesEnvironment=yes
UninstallDisplayIcon={app}\{#AppExeName}
UninstallDisplayName={#AppName}
CloseApplications=yes
RestartApplications=no
SetupLogging=yes

[Languages]
Name: "russian"; MessagesFile: "compiler:Languages\Russian.isl"
Name: "english"; MessagesFile: "compiler:Default.isl"

[CustomMessages]
russian.TaskAddToPath=Добавить команду «hub» в пользовательский PATH (для запуска из PowerShell)
english.TaskAddToPath=Add the "hub" command to user PATH (for PowerShell)
russian.TaskDesktopIcon=Создать ярлык на рабочем столе
english.TaskDesktopIcon=Create a desktop shortcut
russian.GroupAdditional=Дополнительные задачи:
english.GroupAdditional=Additional tasks:
russian.LaunchApp=Запустить {#AppName}
english.LaunchApp=Launch {#AppName}

[Tasks]
Name: "desktopicon"; Description: "{cm:TaskDesktopIcon}"; GroupDescription: "{cm:GroupAdditional}"; Flags: unchecked
Name: "addtopath"; Description: "{cm:TaskAddToPath}"; GroupDescription: "{cm:GroupAdditional}"; Flags: unchecked

[Files]
Source: "{#SourceDir}\{#AppExeName}"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#SourceDir}\{#CliExeName}"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{autoprograms}\{#AppName}"; Filename: "{app}\{#AppExeName}"
Name: "{autodesktop}\{#AppName}"; Filename: "{app}\{#AppExeName}"; Tasks: desktopicon

[Run]
Filename: "{app}\{#AppExeName}"; Description: "{cm:LaunchApp}"; Flags: nowait postinstall skipifsilent

[Code]
const
  EnvKey = 'Environment';
  AppStateKey = 'Software\HubNeuro\Desktop';
  PathAddedValue = 'PathAdded';

function NormalizeDir(const Value: string): string;
begin
  Result := RemoveBackslashUnlessRoot(Trim(Value));
end;

function PathContainsEntry(const PathValue, TargetDir: string): Boolean;
var
  Remaining, Entry, Needle: string;
  SepPos: Integer;
begin
  Result := False;
  Needle := Uppercase(NormalizeDir(TargetDir));
  if Needle = '' then
    Exit;

  Remaining := PathValue;
  while Remaining <> '' do
  begin
    SepPos := Pos(';', Remaining);
    if SepPos > 0 then
    begin
      Entry := Copy(Remaining, 1, SepPos - 1);
      Delete(Remaining, 1, SepPos);
    end
    else
    begin
      Entry := Remaining;
      Remaining := '';
    end;

    if Uppercase(NormalizeDir(Entry)) = Needle then
    begin
      Result := True;
      Exit;
    end;
  end;
end;

function RemovePathEntry(const PathValue, TargetDir: string): string;
var
  Remaining, Entry, Needle, OutValue: string;
  SepPos: Integer;
begin
  Needle := Uppercase(NormalizeDir(TargetDir));
  OutValue := '';
  Remaining := PathValue;

  while Remaining <> '' do
  begin
    SepPos := Pos(';', Remaining);
    if SepPos > 0 then
    begin
      Entry := Copy(Remaining, 1, SepPos - 1);
      Delete(Remaining, 1, SepPos);
    end
    else
    begin
      Entry := Remaining;
      Remaining := '';
    end;

    if (Trim(Entry) <> '') and (Uppercase(NormalizeDir(Entry)) <> Needle) then
    begin
      if OutValue <> '' then
        OutValue := OutValue + ';';
      OutValue := OutValue + Entry;
    end;
  end;

  Result := OutValue;
end;

procedure AddAppToUserPath(const AppDir: string);
var
  CurrentPath, CleanDir: string;
begin
  CleanDir := NormalizeDir(AppDir);
  if CleanDir = '' then
    Exit;

  if not RegQueryStringValue(HKEY_CURRENT_USER, EnvKey, 'Path', CurrentPath) then
    CurrentPath := '';

  if PathContainsEntry(CurrentPath, CleanDir) then
    Exit;

  if (CurrentPath <> '') and (CurrentPath[Length(CurrentPath)] <> ';') then
    CurrentPath := CurrentPath + ';';
  CurrentPath := CurrentPath + CleanDir;

  if RegWriteExpandStringValue(HKEY_CURRENT_USER, EnvKey, 'Path', CurrentPath) then
  begin
    if not RegWriteDWordValue(HKEY_CURRENT_USER, AppStateKey, PathAddedValue, 1) then
      Log('Failed to write HKCU\Software\HubNeuro\Desktop\PathAdded');
  end
  else
    Log('Failed to update HKCU\Environment\Path');
end;

function RemoveAppFromUserPath(const AppDir: string): Boolean;
var
  CurrentPath, UpdatedPath: string;
begin
  Result := True;
  if not RegQueryStringValue(HKEY_CURRENT_USER, EnvKey, 'Path', CurrentPath) then
    Exit;

  UpdatedPath := RemovePathEntry(CurrentPath, AppDir);
  if UpdatedPath <> CurrentPath then
  begin
    if not RegWriteExpandStringValue(HKEY_CURRENT_USER, EnvKey, 'Path', UpdatedPath) then
    begin
      Log('Failed to clean HKCU\Environment\Path');
      Result := False;
    end;
  end;
end;

procedure CurStepChanged(CurStep: TSetupStep);
begin
  if (CurStep = ssPostInstall) and WizardIsTaskSelected('addtopath') then
    AddAppToUserPath(ExpandConstant('{app}'));
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  PathAdded: Cardinal;
begin
  if CurUninstallStep = usPostUninstall then
  begin
    PathAdded := 0;
    if RegQueryDWordValue(HKEY_CURRENT_USER, AppStateKey, PathAddedValue, PathAdded) then
    begin
      if PathAdded = 1 then
      begin
        if RemoveAppFromUserPath(ExpandConstant('{app}')) then
        begin
          RegDeleteValue(HKEY_CURRENT_USER, AppStateKey, PathAddedValue);
          RegDeleteKeyIfEmpty(HKEY_CURRENT_USER, AppStateKey);
          RegDeleteKeyIfEmpty(HKEY_CURRENT_USER, 'Software\HubNeuro');
        end;
      end;
    end;
  end;
end;
