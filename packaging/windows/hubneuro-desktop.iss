; Per-user Inno Setup 6 installer for HubNeuro Desktop (Windows x64).
; Build: iscc /DAppVersion=0.1.0 /DSourceDir=..\..\dist /DOutputDir=..\..\dist packaging\windows\hubneuro-desktop.iss

#ifndef AppVersion
  #define AppVersion "0.1.2"
#endif

#ifndef SourceDir
  #define SourceDir "..\..\target\release"
#endif

#ifndef OutputDir
  #define OutputDir "..\..\dist"
#endif

#define AppName "HubNeuro Desktop"
#define AppExeName "HubNeuro.exe"
#define LegacyAppExeName "hubneuro-app.exe"
#define CliExeName "hub.exe"
#define AppPublisher "HubNeuro"
#define AppId "{{6B4E9A2F-4F7D-4C2B-9A35-5A7C2D18F0B4}"

[Setup]
AppId={#AppId}
AppName={#AppName}
AppVersion={#AppVersion}
AppVerName={#AppName} {#AppVersion}
AppPublisher={#AppPublisher}
VersionInfoProductName={#AppName}
VersionInfoVersion={#AppVersion}.0
VersionInfoProductVersion={#AppVersion}
VersionInfoCompany={#AppPublisher}
VersionInfoDescription={#AppName} Installer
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
russian.TaskInstallCli=Установить консольную утилиту «hub» (для PowerShell)
english.TaskInstallCli=Install the "hub" command-line tool (for PowerShell)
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
Name: "installcli"; Description: "{cm:TaskInstallCli}"; GroupDescription: "{cm:GroupAdditional}"; Flags: unchecked
Name: "addtopath"; Description: "{cm:TaskAddToPath}"; GroupDescription: "{cm:GroupAdditional}"; Flags: unchecked

[InstallDelete]
Type: files; Name: "{app}\{#LegacyAppExeName}"

[Files]
Source: "{#SourceDir}\{#AppExeName}"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#SourceDir}\{#CliExeName}"; DestDir: "{app}"; Tasks: installcli; Flags: ignoreversion
Source: "..\..\LICENSE"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\THIRD_PARTY_NOTICES"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{autoprograms}\{#AppName}"; Filename: "{app}\{#AppExeName}"
Name: "{autodesktop}\{#AppName}"; Filename: "{app}\{#AppExeName}"; Tasks: desktopicon

[Run]
Filename: "{app}\{#AppExeName}"; Description: "{cm:LaunchApp}"; Flags: nowait postinstall skipifsilent

[Code]
const
  EnvKey='Environment';
  StateKey='Software\HubNeuro\Desktop';
  PName='Path';
  AddedVal='PathAdded';
  EntryVal='PathAddedEntry';
  TypeVal='PathAddedType';
  CliOwnedVal='CliInstalled';
  CliPathVal='CliInstalledPath';
  CliHashVal='CliInstalledSha256';
  RegSz=1;
  RegExp=2;

function RegOpenKeyExW(hKey:Integer; lpSubKey:String; ulOptions:Cardinal;
  samDesired:Cardinal; var phkResult:Integer):Integer;
external 'RegOpenKeyExW@advapi32.dll stdcall';

function RegQueryValueExW(hKey:Integer; lpValueName:String; lpReserved:Cardinal;
  var lpType:Cardinal; lpData:Cardinal; var lpcbData:Cardinal):Integer;
external 'RegQueryValueExW@advapi32.dll stdcall';

function RegCloseKey(hKey:Integer):Integer;
external 'RegCloseKey@advapi32.dll stdcall';

function NormalizeDir(const Value:string):string;
begin
  Result:=RemoveBackslashUnlessRoot(Trim(Value));
end;

function ReadUserPath(var Value:String; var Exists:Boolean; var WType:Cardinal):Boolean;
var H, RC:Integer; T, S:Cardinal;
begin
  Result:=False; Value:=''; WType:=RegExp;
  Exists:=RegValueExists(HKEY_CURRENT_USER,EnvKey,PName);
  if not Exists then begin Result:=True; Exit; end;
  H:=0;
  RC:=RegOpenKeyExW(HKEY_CURRENT_USER,EnvKey,0,1,H);
  if RC<>0 then begin Log('Path open error: '+IntToStr(RC)); Exit; end;
  try
    T:=0; S:=0;
    RC:=RegQueryValueExW(H,PName,0,T,0,S);
  finally
    RegCloseKey(H);
  end;
  if (RC<>0) and (RC<>234) then begin Log('Path type error: '+IntToStr(RC)); Exit; end;
  if (T<>RegSz) and (T<>RegExp) then begin Log('Path type: '+IntToStr(T)); Exit; end;
  if not RegQueryStringValue(HKEY_CURRENT_USER,EnvKey,PName,Value) then begin Log('Path read failed'); Exit; end;
  WType:=T; Result:=True;
end;

function WriteUserPath(const Value:String; WType:Cardinal):Boolean;
begin
  Result:=False;
  if WType=RegSz then Result:=RegWriteStringValue(HKEY_CURRENT_USER,EnvKey,PName,Value)
  else if WType=RegExp then Result:=RegWriteExpandStringValue(HKEY_CURRENT_USER,EnvKey,PName,Value)
  else Log('Path write refused: '+IntToStr(WType));
end;

function PathOp(const P, Target:String; RemoveFirst:Boolean; var OutP:String):Integer;
var R, E, N:String; Sep:Integer; First, Removed:Boolean;
begin
  Result:=0; OutP:=''; First:=True; Removed:=False;
  N:=Uppercase(NormalizeDir(Target)); if N='' then begin OutP:=P; Exit; end;
  R:=P;
  repeat
    Sep:=Pos(';',R);
    if Sep>0 then begin E:=Copy(R,1,Sep-1); Delete(R,1,Sep); end
    else begin E:=R; R:=''; end;
    if (Trim(E)<>'') and (Uppercase(NormalizeDir(E))=N) then
    begin
      Result:=Result+1;
      if RemoveFirst and (not Removed) then Removed:=True
      else begin
        if not First then OutP:=OutP+';';
        OutP:=OutP+E; First:=False;
      end;
    end
    else begin
      if not First then OutP:=OutP+';';
      OutP:=OutP+E; First:=False;
    end;
  until Sep=0;
end;

procedure ClearPathMarkers;
begin
  RegDeleteValue(HKEY_CURRENT_USER,StateKey,EntryVal);
  RegDeleteValue(HKEY_CURRENT_USER,StateKey,TypeVal);
  RegDeleteValue(HKEY_CURRENT_USER,StateKey,AddedVal);
  RegDeleteKeyIfEmpty(HKEY_CURRENT_USER,StateKey);
  RegDeleteKeyIfEmpty(HKEY_CURRENT_USER,'Software\HubNeuro');
end;

procedure ClearCliMarkers;
begin
  RegDeleteValue(HKEY_CURRENT_USER,StateKey,CliHashVal);
  RegDeleteValue(HKEY_CURRENT_USER,StateKey,CliPathVal);
  RegDeleteValue(HKEY_CURRENT_USER,StateKey,CliOwnedVal);
  RegDeleteKeyIfEmpty(HKEY_CURRENT_USER,StateKey);
  RegDeleteKeyIfEmpty(HKEY_CURRENT_USER,'Software\HubNeuro');
end;

function SafeFileSha256(const FilePath:String):String;
begin
  Result:='';
  if not FileExists(FilePath) then Exit;
  try
    Result:=Lowercase(GetSHA256OfFile(FilePath));
  except
    Result:='';
  end;
end;

procedure RecordOwnedCli(const CliPath:String);
var H, Norm:String; Ok:Boolean;
begin
  Norm:=NormalizeDir(CliPath);
  if Norm='' then Exit;
  H:=SafeFileSha256(Norm);
  if H='' then begin Log('CLI ownership hash skipped; file missing or unreadable: '+Norm); Exit; end;
  Ok:=RegWriteDWordValue(HKEY_CURRENT_USER,StateKey,CliOwnedVal,1);
  if Ok then Ok:=RegWriteStringValue(HKEY_CURRENT_USER,StateKey,CliPathVal,Norm);
  if Ok then Ok:=RegWriteStringValue(HKEY_CURRENT_USER,StateKey,CliHashVal,H);
  if not Ok then begin Log('CLI ownership marker write failed'); ClearCliMarkers; end;
end;

procedure TryRemoveOwnedCli(const TargetPath:String);
var Owned:Cardinal; SavedPath, SavedHash, CurHash, NormTarget:String;
begin
  Owned:=0;
  if not RegQueryDWordValue(HKEY_CURRENT_USER,StateKey,CliOwnedVal,Owned) then Exit;
  if Owned<>1 then Exit;
  SavedPath:=''; SavedHash:='';
  if (not RegQueryStringValue(HKEY_CURRENT_USER,StateKey,CliPathVal,SavedPath)) or
     (not RegQueryStringValue(HKEY_CURRENT_USER,StateKey,CliHashVal,SavedHash)) then
  begin
    Log('CLI ownership metadata incomplete; leaving existing file untouched');
    Exit;
  end;
  NormTarget:=NormalizeDir(TargetPath);
  SavedPath:=NormalizeDir(SavedPath);
  if (NormTarget='') or (Uppercase(SavedPath)<>Uppercase(NormTarget)) then Exit;
  if not FileExists(NormTarget) then begin ClearCliMarkers; Exit; end;
  CurHash:=SafeFileSha256(NormTarget);
  if (CurHash<>'') and (CurHash=Lowercase(Trim(SavedHash))) then
  begin
    if DeleteFile(NormTarget) then ClearCliMarkers
    else Log('Owned CLI removal failed; markers kept: '+NormTarget);
  end
  else begin
    Log('Leaving user-modified or foreign hub.exe untouched: '+NormTarget);
    ClearCliMarkers;
  end;
end;

function ReadMarker(var Entry:String; var Found:Boolean):Boolean;
begin
  Entry:=''; Found:=RegValueExists(HKEY_CURRENT_USER,StateKey,EntryVal);
  if not Found then begin Result:=True; Exit; end;
  if not RegQueryStringValue(HKEY_CURRENT_USER,StateKey,EntryVal,Entry) then
  begin Log('PathAddedEntry read failed'); Result:=False; Exit; end;
  Result:=True;
end;

function RemoveEntryFromPath(const E:String):Boolean;
var P, N:String; Ex:Boolean; T:Cardinal; C:Integer;
begin
  Result:=False; if NormalizeDir(E)='' then Exit;
  if not ReadUserPath(P,Ex,T) then Exit;
  if not Ex then begin Result:=True; Exit; end;
  C:=PathOp(P,E,True,N);
  if C=0 then begin Result:=True; Exit; end;
  if C>1 then begin Log('Ambiguous PATH: '+E); Exit; end;
  if N=P then Exit;
  if not WriteUserPath(N,T) then begin Log('PATH cleanup failed'); Exit; end;
  Result:=True;
end;

procedure AddAppToUserPath(const Dir:String);
var P, N, D:String; Ex, Ok:Boolean; T:Cardinal;
begin
  D:=NormalizeDir(Dir); if D='' then Exit;
  if not ReadUserPath(P,Ex,T) then Exit;
  if PathOp(P,D,False,N)>0 then Exit;
  if Ex and (P<>'') then N:=P+';'+D else N:=D;
  Ok:=RegWriteDWordValue(HKEY_CURRENT_USER,StateKey,AddedVal,1);
  if Ok then Ok:=RegWriteStringValue(HKEY_CURRENT_USER,StateKey,EntryVal,D);
  if Ok then Ok:=RegWriteDWordValue(HKEY_CURRENT_USER,StateKey,TypeVal,T);
  if not Ok then begin Log('PATH marker write failed; PATH unchanged'); ClearPathMarkers; Exit; end;
  if not WriteUserPath(N,T) then begin Log('PATH update failed; markers cleared'); ClearPathMarkers; Exit; end;
end;

procedure CurStepChanged(CurStep:TSetupStep);
var D, Old, CliPath:String; Found:Boolean;
begin
  if CurStep<>ssPostInstall then Exit;
  D:=NormalizeDir(ExpandConstant('{app}'));
  CliPath:=D+'\'+ExpandConstant('{#CliExeName}');
  if WizardIsTaskSelected('installcli') then RecordOwnedCli(CliPath)
  else TryRemoveOwnedCli(CliPath);
  if not ReadMarker(Old,Found) then Exit;
  Old:=NormalizeDir(Old);
  if Found and (Old<>'') and (Uppercase(Old)<>Uppercase(D)) then
  begin
    if not RemoveEntryFromPath(Old) then begin Log('Previous PATH removal failed: '+Old); Exit; end;
    ClearPathMarkers;
  end;
  if WizardIsTaskSelected('installcli') and WizardIsTaskSelected('addtopath') then AddAppToUserPath(D)
  else if Found and (Old<>'') then
  begin
    if RemoveEntryFromPath(Old) then ClearPathMarkers
    else Log('Unselected CLI PATH removal failed; markers kept: '+Old);
  end;
end;

procedure CurUninstallStepChanged(CurUninstallStep:TUninstallStep);
var A:Cardinal; E:String; F:Boolean;
begin
  if CurUninstallStep<>usPostUninstall then Exit;
  ClearCliMarkers;
  A:=0; if not RegQueryDWordValue(HKEY_CURRENT_USER,StateKey,AddedVal,A) then Exit;
  if A<>1 then Exit;
  if not ReadMarker(E,F) then Exit;
  E:=NormalizeDir(E);
  if (not F) or (E='') then E:=NormalizeDir(ExpandConstant('{app}'));
  if E='' then Exit;
  if RemoveEntryFromPath(E) then ClearPathMarkers
  else Log('Owned PATH removal failed; markers kept: '+E);
end;
