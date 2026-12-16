<#
.SYNOPSIS
    Gestion graphique de l'accès des applications Entra aux boîtes aux lettres Exchange Online
    (Application Access Policies + groupes de sécurité à extension messagerie).

.DESCRIPTION
    - Connexion à Exchange Online (module ExchangeOnlineManagement).
    - Liste des Application Access Policies du tenant (une ligne par application + groupe).
    - Ajout / retrait de boîtes aux lettres dans le groupe de portée d'une politique.
    - Test de l'accès d'une application à une boîte (Test-ApplicationAccessPolicy).
    - Création d'une politique, avec création du groupe de sécurité si besoin.
    Chaque commande Exchange exécutée est inscrite dans le journal en bas de la fenêtre.

.PARAMETER Demo
    Démarre avec des données fictives, sans connexion à un tenant.

.PARAMETER LauncherPath
    Renseigné par Gestion-AccesBoites.exe : chemin de l'exe, pour que l'épinglage à la barre des tâches relance l'exe.

.EXAMPLE
    powershell.exe -NoProfile -STA -ExecutionPolicy Bypass -File .\Gestion-AccesBoites.ps1

.EXAMPLE
    powershell.exe -NoProfile -STA -ExecutionPolicy Bypass -File .\Gestion-AccesBoites.ps1 -Demo
#>
[CmdletBinding()]
param(
    [switch]$Demo,
    [string]$LauncherPath,
    # Usage interne : processus Microsoft Graph lancé par l'appli (liste des applications d'entreprise).
    [switch]$GraphWorker,
    [string]$GraphAction = 'List',
    [string]$GraphTenant,
    [string]$GraphResult,
    [int]$GraphParent,
    [long]$OwnerWindow
)

Set-StrictMode -Off
$ErrorActionPreference = 'Stop'
$ScriptPath = $PSCommandPath

# WPF exige un thread STA : on se relance si besoin.
if ([System.Threading.Thread]::CurrentThread.ApartmentState -ne [System.Threading.ApartmentState]::STA) {
    $relaunch = @('-NoProfile', '-STA', '-ExecutionPolicy', 'Bypass', '-File', "`"$PSCommandPath`"")
    if ($Demo) { $relaunch += '-Demo' }
    if ($LauncherPath) { $relaunch += @('-LauncherPath', "`"$LauncherPath`"") }
    Start-Process -FilePath (Get-Process -Id $PID).Path -ArgumentList $relaunch
    return
}

Add-Type -AssemblyName PresentationFramework, PresentationCore, WindowsBase

# Lancée par l'exe, la console est masquée : une erreur avant l'ouverture de la fenêtre doit rester visible.
trap {
    if (-not $script:WindowOpened) {
        [void][System.Windows.MessageBox]::Show(
            "L'application n'a pas pu démarrer.`n`n$($_.Exception.Message)",
            'Accès des applications aux boîtes aux lettres', 'OK', 'Error')
    }
    break
}

# Intégration Windows : console masquée par l'exe, identité propre dans la barre des tâches.
$script:ShellReady = $false
try {
    Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;

public static class AclShell {
    [DllImport("kernel32.dll")] static extern IntPtr GetConsoleWindow();
    [DllImport("user32.dll")] static extern bool IsWindowVisible(IntPtr hwnd);
    [DllImport("user32.dll")] static extern bool GetWindowRect(IntPtr hwnd, out Rect rect);
    [DllImport("user32.dll")] static extern bool SetWindowPos(IntPtr hwnd, IntPtr after, int x, int y, int cx, int cy, uint flags);
    [DllImport("user32.dll")] static extern bool AllowSetForegroundWindow(int processId);
    [StructLayout(LayoutKind.Sequential)] struct Rect { public int Left, Top, Right, Bottom; }

    // La fenêtre de connexion Microsoft appartient à un autre processus (courtier WAM) : sans cette
    // autorisation, Windows l'ouvre derrière l'appli. Sans effet si l'appelant n'est pas au premier plan.
    public static void LetOthersTakeForeground() { AllowSetForegroundWindow(-1); } // ASFW_ANY

    public static bool HasVisibleConsole() {
        IntPtr console = GetConsoleWindow();
        return console != IntPtr.Zero && IsWindowVisible(console);
    }

    // La fenêtre de connexion Microsoft (WAM) se centre sur la console. Quand l'exe l'a masquée,
    // on la place sous la fenêtre de l'appli pour que la connexion s'ouvre au centre de l'appli.
    public static void MoveHiddenConsoleUnder(IntPtr hwnd) {
        IntPtr console = GetConsoleWindow();
        if (console == IntPtr.Zero || IsWindowVisible(console)) return;
        Rect r;
        if (!GetWindowRect(hwnd, out r)) return;
        SetWindowPos(console, IntPtr.Zero, r.Left, r.Top, r.Right - r.Left, r.Bottom - r.Top, 0x0010 | 0x0004); // NOACTIVATE | NOZORDER
    }

    [ComImport, Guid("886D8EEB-8CF2-4446-8D02-CDBA1DBDCF99"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    interface IPropertyStore {
        void GetCount(out uint count);
        void GetAt(uint index, out PropertyKey key);
        void GetValue(ref PropertyKey key, out PropVariant value);
        void SetValue(ref PropertyKey key, ref PropVariant value);
        void Commit();
    }
    [StructLayout(LayoutKind.Sequential)] struct PropertyKey { public Guid FormatId; public uint PropertyId; }
    [StructLayout(LayoutKind.Explicit)] struct PropVariant {
        [FieldOffset(0)] public ushort VarType;
        [FieldOffset(8)] public IntPtr Pointer;
        [FieldOffset(16)] public IntPtr Padding;
    }
    [DllImport("shell32.dll")] static extern int SHGetPropertyStoreForWindow(IntPtr hwnd, ref Guid iid, [MarshalAs(UnmanagedType.Interface)] out IPropertyStore store);
    [DllImport("ole32.dll")] static extern int PropVariantClear(ref PropVariant value);

    static void SetString(IPropertyStore store, uint id, string value) {
        var key = new PropertyKey { FormatId = new Guid("9F4C2855-9F79-4B39-A8D0-E1D42DE1D5F3"), PropertyId = id };
        var variant = new PropVariant { VarType = 31, Pointer = Marshal.StringToCoTaskMemUni(value) }; // VT_LPWSTR
        try { store.SetValue(ref key, ref variant); } finally { PropVariantClear(ref variant); }
    }

    // Sans cela, la fenêtre est regroupée avec PowerShell dans la barre des tâches, et l'épingler épinglerait PowerShell.
    public static void SetTaskbarIdentity(IntPtr hwnd, string appId, string relaunchCommand, string displayName, string iconResource) {
        var iid = new Guid("886D8EEB-8CF2-4446-8D02-CDBA1DBDCF99");
        IPropertyStore store;
        if (SHGetPropertyStoreForWindow(hwnd, ref iid, out store) != 0 || store == null) return;
        try {
            SetString(store, 2, relaunchCommand);                       // System.AppUserModel.RelaunchCommand
            SetString(store, 4, displayName);                           // System.AppUserModel.RelaunchDisplayNameResource
            if (!string.IsNullOrEmpty(iconResource)) SetString(store, 3, iconResource); // System.AppUserModel.RelaunchIconResource
            SetString(store, 5, appId);                                 // System.AppUserModel.ID, posé en dernier
            store.Commit();
        }
        finally { Marshal.ReleaseComObject(store); }
    }
}
'@
    $script:ShellReady = $true
}
catch { }

#region ---------- Microsoft Graph (processus séparé) ----------
# Lecture seule dans Entra ID : liste des applications d'entreprise et permissions accordées à une application.
# Graph tourne dans un autre processus PowerShell : ses bibliothèques d'authentification entrent en conflit
# avec celles du module Exchange quand les deux modules sont chargés dans le même processus.
# Le processus reste ouvert pendant la session (une seule connexion) et traite des requêtes déposées
# dans un dossier temporaire : req-<n>.json en entrée, res-<n>.json en sortie.
$GraphScript = @'
$GraphBase = 'https://graph.microsoft.com/v1.0'
# Applications des locataires Microsoft (services first-party) : exclues de la liste.
$MicrosoftOwnerTenants = @('f8cdef31-a31e-4b4a-93e4-5f571e91255a', '72f988bf-86f1-41af-91ab-2d7cd011db47')
$GraphSelect = 'id,appId,displayName,appOwnerOrganizationId,servicePrincipalType,accountEnabled'
# API qui donnent accès au contenu des boîtes : Microsoft Graph et Office 365 Exchange Online (EWS).
$MailboxResourceAppIds = @('00000003-0000-0000-c000-000000000000', '00000002-0000-0ff1-ce00-000000000000')

function Get-GraphValue($Item, [string]$Name) {
    if ($null -eq $Item) { return $null }
    if ($Item -is [System.Collections.IDictionary]) { return $Item[$Name] }
    $Item.$Name
}

function ConvertTo-EntraApp($Item, [string]$TenantId) {
    $owner = [string](Get-GraphValue $Item 'appOwnerOrganizationId')
    [pscustomobject]@{
        ObjectId    = [string](Get-GraphValue $Item 'id')
        AppId       = [string](Get-GraphValue $Item 'appId')
        DisplayName = [string](Get-GraphValue $Item 'displayName')
        Origin      = if ($owner -and $owner -eq $TenantId) { 'Tenant' } elseif ($owner) { 'External' } else { 'Unknown' }
        Enabled     = (Get-GraphValue $Item 'accountEnabled') -ne $false
    }
}

function Select-EntraApps($Items, [string]$TenantId) {
    @($Items | Where-Object {
            [string](Get-GraphValue $_ 'servicePrincipalType') -eq 'Application' -and
            $MicrosoftOwnerTenants -notcontains [string](Get-GraphValue $_ 'appOwnerOrganizationId')
        } | ForEach-Object { ConvertTo-EntraApp $_ $TenantId } | Sort-Object DisplayName, AppId)
}

# Permission « Application » qui ouvre toutes les boîtes du tenant (hors IMAP, POP et SMTP, qui exigent
# en plus une permission sur chaque boîte).
function Test-MailboxPermission([string]$ResourceAppId, [string]$Value) {
    ($MailboxResourceAppIds -contains $ResourceAppId) -and
    ($Value -match '^(Mail|MailboxSettings|Calendars|Contacts|MailboxFolder|MailboxItem)\.' -or $Value -eq 'full_access_as_app')
}

function Get-GraphErrorInfo([string]$Message) {
    if ($Message -match 'cancel|annul') {
        return @{ Kind = 'Cancelled'; Error = 'Connexion à Microsoft Graph annulée.' }
    }
    if ($Message -match 'AADSTS65001|AADSTS90094|AADSTS90095|consent|approval|approbation') {
        return @{ Kind = 'Consent'; Error = "Le compte n'a pas le consentement pour Application.Read.All sur l'application « Microsoft Graph Command Line Tools ». Un administrateur général ou d'applications peut l'accorder à la connexion. Détail : $Message" }
    }
    @{ Kind = 'Error'; Error = $Message }
}

function Get-GraphPages([string]$Uri) {
    $items = New-Object System.Collections.ArrayList
    while ($Uri) {
        $page = Invoke-MgGraphRequest -Method GET -Uri $Uri -ErrorAction Stop
        foreach ($item in @(Get-GraphValue $page 'value')) { if ($null -ne $item) { [void]$items.Add($item) } }
        $Uri = [string](Get-GraphValue $page '@odata.nextLink')
    }
    $items
}

# Objet Graph, ou $null s'il n'existe pas (404).
function Get-GraphObject([string]$Uri) {
    try { Invoke-MgGraphRequest -Method GET -Uri $Uri -ErrorAction Stop }
    catch {
        if ($_.Exception.Message -match 'NotFound|\b404\b|Request_ResourceNotFound|does not exist') { return $null }
        throw
    }
}

function Connect-EntraGraph([string]$Tenant) {
    if (-not (Get-Module -ListAvailable -Name Microsoft.Graph.Authentication)) {
        return @{ Ok = $false; Kind = 'ModuleMissing'; Error = "Le module Microsoft.Graph.Authentication n'est pas installé sur ce poste." }
    }
    Import-Module Microsoft.Graph.Authentication -ErrorAction Stop
    $connect = @{ Scopes = 'Application.Read.All'; ContextScope = 'Process'; NoWelcome = $true; ErrorAction = 'Stop' }
    if ($Tenant) { $connect.TenantId = $Tenant }
    Connect-MgGraph @connect
    $context = Get-MgContext
    $tenantId = [string]$context.TenantId
    if ($Tenant -match '^[0-9a-fA-F-]{36}$' -and $Tenant -ne '00000000-0000-0000-0000-000000000000' -and $tenantId -and $tenantId -ne $Tenant) {
        try { $null = Disconnect-MgGraph -ErrorAction SilentlyContinue } catch { }
        return @{ Ok = $false; Kind = 'Error'; Error = "Le compte $($context.Account) est connecté à un autre tenant ($tenantId) que celui d'Exchange Online ($Tenant)." }
    }
    @{ Ok = $true; TenantId = $tenantId; Account = [string]$context.Account }
}

function Get-EntraAppList([string]$TenantId) {
    $items = @(Get-GraphPages "$GraphBase/servicePrincipals?`$select=$GraphSelect&`$top=999")
    @{ Ok = $true; Total = $items.Count; Apps = @(Select-EntraApps $items $TenantId) }
}

# Permissions « Application » accordées (consentement administrateur) à une application d'entreprise.
function Get-EntraPermissions([string]$ObjectId, [hashtable]$ResourceCache) {
    $sp = Get-GraphObject "$GraphBase/servicePrincipals/$($ObjectId)?`$select=id,appId,displayName"
    if (-not $sp) {
        # Erreur fréquente : l'ID d'objet de l'inscription d'application au lieu de celui de l'application d'entreprise.
        $application = Get-GraphObject "$GraphBase/applications/$($ObjectId)?`$select=id,appId,displayName"
        return @{
            Ok = $true; Found = $false; IsApplicationObject = [bool]$application
            AppId = [string](Get-GraphValue $application 'appId'); DisplayName = [string](Get-GraphValue $application 'displayName')
        }
    }
    $permissions = New-Object System.Collections.ArrayList
    foreach ($assignment in @(Get-GraphPages "$GraphBase/servicePrincipals/$($ObjectId)/appRoleAssignments?`$top=999")) {
        $roleId = [string](Get-GraphValue $assignment 'appRoleId')
        if (-not $roleId -or $roleId -eq '00000000-0000-0000-0000-000000000000') { continue }
        $resourceId = [string](Get-GraphValue $assignment 'resourceId')
        if (-not $ResourceCache.ContainsKey($resourceId)) {
            $ResourceCache[$resourceId] = Get-GraphObject "$GraphBase/servicePrincipals/$($resourceId)?`$select=id,appId,displayName,appRoles"
        }
        $resource = $ResourceCache[$resourceId]
        $role = @(Get-GraphValue $resource 'appRoles') | Where-Object { $_ -and [string](Get-GraphValue $_ 'id') -eq $roleId } | Select-Object -First 1
        $value = if ($role) { [string](Get-GraphValue $role 'value') } else { $roleId }
        $resourceAppId = [string](Get-GraphValue $resource 'appId')
        $resourceName = [string](Get-GraphValue $assignment 'resourceDisplayName')
        if (-not $resourceName) { $resourceName = [string](Get-GraphValue $resource 'displayName') }
        [void]$permissions.Add([pscustomobject]@{
                Resource = $resourceName; ResourceAppId = $resourceAppId; Value = $value
                Mailbox = [bool](Test-MailboxPermission $resourceAppId $value)
            })
    }
    @{
        Ok = $true; Found = $true; AppId = [string](Get-GraphValue $sp 'appId'); DisplayName = [string](Get-GraphValue $sp 'displayName')
        Permissions = @($permissions | Sort-Object @{ Expression = { -not $_.Mailbox } }, Resource, Value)
    }
}

function Install-GraphModule {
    $nuget = Get-PackageProvider -ListAvailable -Name NuGet -ErrorAction SilentlyContinue |
        Where-Object { $_.Version -ge [version]'2.8.5.201' }
    if (-not $nuget) { $null = Install-PackageProvider -Name NuGet -MinimumVersion 2.8.5.201 -Scope CurrentUser -Force -ErrorAction Stop }
    Install-Module -Name Microsoft.Graph.Authentication -Scope CurrentUser -Force -AllowClobber -ErrorAction Stop
    @{ Ok = $true }
}

function Write-GraphFile([string]$Path, $Data) {
    $json = ConvertTo-Json -InputObject $Data -Depth 6 -Compress
    $part = "$Path.part"
    [System.IO.File]::WriteAllText($part, $json, (New-Object System.Text.UTF8Encoding $false))
    Move-Item -LiteralPath $part -Destination $Path -Force
}

# Nom choisi pour ne pas croiser les alias du module (Invoke-GraphRequest, Connect-Graph… : un alias passe avant une fonction).
function Invoke-EntraRequest($Request, $Session, [hashtable]$ResourceCache) {
    try {
        switch ([string]$Request.Action) {
            'List' { return Get-EntraAppList $Session.TenantId }
            'Permissions' { return Get-EntraPermissions ([string]$Request.ObjectId) $ResourceCache }
            default { return @{ Ok = $false; Kind = 'Error'; Error = "Requête inconnue : $($Request.Action)" } }
        }
    }
    catch {
        $info = Get-GraphErrorInfo $_.Exception.Message
        return @{ Ok = $false; Kind = $info.Kind; Error = $info.Error }
    }
}

# Connexion, puis traitement des requêtes jusqu'à « Quit », la fermeture de l'appli ou 60 minutes d'inactivité.
function Start-GraphSession([string]$Tenant, [string]$Folder, [int]$ParentId) {
    try { $session = Connect-EntraGraph $Tenant }
    catch {
        $info = Get-GraphErrorInfo $_.Exception.Message
        $session = @{ Ok = $false; Kind = $info.Kind; Error = $info.Error }
    }
    Write-GraphFile (Join-Path $Folder 'session.json') $session
    if (-not $session.Ok) { return }
    $cache = @{}
    $lastActivity = Get-Date
    $lastCheck = Get-Date
    try {
        while ($true) {
            if (((Get-Date) - $lastCheck).TotalSeconds -ge 2) {
                $lastCheck = Get-Date
                if (-not (Test-Path -LiteralPath $Folder)) { break }
                if ($ParentId -and -not (Get-Process -Id $ParentId -ErrorAction SilentlyContinue)) { break }
            }
            $files = @(Get-ChildItem -LiteralPath $Folder -Filter 'req-*.json' -ErrorAction SilentlyContinue | Sort-Object { [int]$_.BaseName.Substring(4) })
            foreach ($file in $files) {
                $id = $file.BaseName.Substring(4)
                $request = $null
                try { $request = [System.IO.File]::ReadAllText($file.FullName, [System.Text.Encoding]::UTF8) | ConvertFrom-Json } catch { }
                Remove-Item -LiteralPath $file.FullName -Force -ErrorAction SilentlyContinue
                if ($request.Action -eq 'Quit') { return }
                try { $result = Invoke-EntraRequest $request $session $cache }
                catch { $result = @{ Ok = $false; Kind = 'Error'; Error = "Erreur interne du processus Microsoft Graph : $($_.Exception.Message)" } }
                Write-GraphFile (Join-Path $Folder "res-$id.json") $result
                $lastActivity = Get-Date
            }
            if (((Get-Date) - $lastActivity).TotalMinutes -ge 60) { break }
            Start-Sleep -Milliseconds 150
        }
    }
    finally {
        try { $null = Disconnect-MgGraph -ErrorAction SilentlyContinue } catch { }
    }
}

function Invoke-GraphWorker([string]$Action, [string]$Tenant, [string]$Target, [long]$Owner, [int]$ParentId, [bool]$IsDemo) {
    # La fenêtre de connexion Microsoft (WAM) se centre sur la console masquée : on la place sous l'appli.
    if ($Owner -and ('AclShell' -as [type])) { try { [AclShell]::MoveHiddenConsoleUnder([IntPtr]$Owner) } catch { } }
    if ('AclShell' -as [type]) { try { [AclShell]::LetOthersTakeForeground() } catch { } }
    if ($Action -eq 'Install') {
        try { $result = if ($IsDemo) { Start-Sleep -Milliseconds 1500; @{ Ok = $true } } else { Install-GraphModule } }
        catch { $result = @{ Ok = $false; Kind = 'Error'; Error = $_.Exception.Message } }
        Write-GraphFile $Target $result
    }
    else { Start-GraphSession $Tenant $Target $ParentId }
}
'@

# Mode démo : Microsoft Graph simulé, avec les mêmes identifiants que les données Exchange fictives.
# GESTIONACCES_DEMO_GRAPH simule les cas particuliers : ModuleMissing, Consent, Cancel, Slow, Empty, Revoked.
$GraphDemoScript = @'
$GraphDemo = @{ Connected = $false; Tenant = '00000000-0000-0000-0000-000000000000' }
$DemoGraphRes = '3d7b2f91-0c4e-4a86-b5d1-9e2f6a8c4b07'
$DemoExoRes = '8e4c1a73-5b2d-4f90-a6e8-1d3c7b9f2a54'
$DemoRoles = @{
    'Mail.Read' = @($DemoGraphRes, 'a1b2c3d4-0001-4000-8000-000000000001')
    'Mail.Send' = @($DemoGraphRes, 'a1b2c3d4-0002-4000-8000-000000000002')
    'Calendars.Read' = @($DemoGraphRes, 'a1b2c3d4-0003-4000-8000-000000000003')
    'User.Read.All' = @($DemoGraphRes, 'a1b2c3d4-0004-4000-8000-000000000004')
    'full_access_as_app' = @($DemoExoRes, 'a1b2c3d4-0005-4000-8000-000000000005')
    'Exchange.ManageAsApp' = @($DemoExoRes, 'a1b2c3d4-0006-4000-8000-000000000006')
}
$other = '6b2e9d40-3c71-4f58-a1d2-8e0c5b7f4a19'
$microsoft = 'f8cdef31-a31e-4b4a-93e4-5f571e91255a'
$DemoSps = @(
    @('a5d0c2e4-6b13-4f7a-8e29-1c3b5d7f9a20', '3f2a9c1e-7b44-4d0a-9e61-2c8d5f0b7a13', 'Agent IA – Boîtes partagées', $GraphDemo.Tenant, @('Mail.Read', 'Mail.Send')),
    @('e91b3c57-2a64-4f1d-8c0e-7b5a9d2f6e13', 'c7e4a2b9-1d3f-4e8a-9b6c-5f0d2e7a8c41', 'Archivage Graph', $GraphDemo.Tenant, @('Mail.Read', 'User.Read.All')),
    @('4c8e1f27-9d35-4b60-a7e2-0f6b3d9c5a18', '8b1d6e02-55c3-4f9a-b2e7-91a4c3d0f6e8', 'Outil de sauvegarde', $other, @('full_access_as_app')),
    @('d47c1a93-5e2b-4c06-a8f1-3b9e6d2c0f57', '0b6f3d21-9c4e-4a87-b5d2-7e1f0a3c6b94', 'Outil RH', $GraphDemo.Tenant, @()),
    @('7f3a0d6b-8e21-4c95-b4f7-2a9e1c6d8b30', '5e9b2c47-1a6d-4f83-9c0e-7d4b8a2f6e15', 'Connecteur CRM Fabrikam', $other, @('Calendars.Read')),
    @('2b6d9e14-c3a8-4f71-8d05-6e1a7c3f9b42', '9a1c5e83-4b7f-4d26-a0e9-3c8f6b2d7e51', 'Signature mail Contoso', $GraphDemo.Tenant, @('User.Read.All')),
    @('c0e7a3f5-1d49-4b82-9f6c-8a2d5e0b7c63', 'e4d8b1a6-7c2f-4e95-b3a0-9f6c1e5d8a27', 'Northwind – Archivage légal', $other, @('Mail.Read')),
    @('91f4b6d2-0a3e-4c87-a5b9-2d7e8c1f3a06', '6c3f9a2e-8d15-4b70-9e4a-1b7d5c0f2e88', 'Microsoft Graph Command Line Tools', $microsoft, @()),
    @($DemoGraphRes, '00000003-0000-0000-c000-000000000000', 'Microsoft Graph', $microsoft, @()),
    @($DemoExoRes, '00000002-0000-0ff1-ce00-000000000000', 'Office 365 Exchange Online', $microsoft, @())
) | ForEach-Object {
    $sp = @{ id = $_[0]; appId = $_[1]; displayName = $_[2]; appOwnerOrganizationId = $_[3]; servicePrincipalType = 'Application'; accountEnabled = $true; Granted = $_[4] }
    $sp.appRoles = @($DemoRoles.Keys | Where-Object { $DemoRoles[$_][0] -eq $sp.id } | ForEach-Object { @{ id = $DemoRoles[$_][1]; value = $_ } })
    $sp
}
# Inscriptions d'applications du tenant : ID d'objet différent de celui de l'application d'entreprise.
$DemoApplications = @{
    '6e1b9d42-7a35-4c80-9f2e-0b8d4a6c1e73' = @{ id = '6e1b9d42-7a35-4c80-9f2e-0b8d4a6c1e73'; appId = '3f2a9c1e-7b44-4d0a-9e61-2c8d5f0b7a13'; displayName = 'Agent IA – Boîtes partagées' }
    'b3f1c6a2-4e87-4d19-8a50-7c2e9d1f6b38' = @{ id = 'b3f1c6a2-4e87-4d19-8a50-7c2e9d1f6b38'; appId = '0b6f3d21-9c4e-4a87-b5d2-7e1f0a3c6b94'; displayName = 'Outil RH' }
}

function Get-Module { [CmdletBinding()] param([switch]$ListAvailable, [string]$Name) if ($env:GESTIONACCES_DEMO_GRAPH -ne 'ModuleMissing') { [pscustomobject]@{ Name = $Name } } }
function Import-Module { [CmdletBinding()] param([string]$Name) }
function Connect-MgGraph {
    [CmdletBinding()] param([string[]]$Scopes, [string]$TenantId, [string]$ContextScope, [switch]$NoWelcome)
    $scenario = [string]$env:GESTIONACCES_DEMO_GRAPH
    Start-Sleep -Milliseconds $(if ($scenario -eq 'Slow') { 60000 } else { 1200 })
    if ($scenario -eq 'Consent') { throw 'AADSTS65001: The user or administrator has not consented to use the application.' }
    if ($scenario -eq 'Cancel') { throw 'User canceled authentication.' }
    $GraphDemo.Connected = $true
}
function Get-MgContext { [pscustomobject]@{ TenantId = $GraphDemo.Tenant; Account = 'admin@contoso-demo.onmicrosoft.com' } }
# Alias exportés par Microsoft.Graph.Authentication 2.x.
Set-Alias -Name Connect-Graph -Value Connect-MgGraph
Set-Alias -Name Disconnect-Graph -Value Disconnect-MgGraph
Set-Alias -Name Invoke-GraphRequest -Value Invoke-MgGraphRequest
Set-Alias -Name Invoke-MgRestMethod -Value Invoke-MgGraphRequest
function Disconnect-MgGraph { [CmdletBinding()] param() $GraphDemo.Connected = $false }
function Invoke-MgGraphRequest {
    [CmdletBinding()] param([string]$Method, [string]$Uri)
    if (-not $GraphDemo.Connected) { throw 'Authentication needed. Please call Connect-MgGraph.' }
    $notFound = 'Response status code does not indicate success: NotFound (Not Found).'
    if ($Uri -match '/servicePrincipals\?') {
        if ($env:GESTIONACCES_DEMO_GRAPH -eq 'Empty') { return @{ value = @($DemoSps | Where-Object { $_.appOwnerOrganizationId -eq $microsoft }) } }
        return @{ value = $DemoSps }
    }
    if ($Uri -match '/servicePrincipals/([0-9a-fA-F-]+)/appRoleAssignments') {
        $sp = $DemoSps | Where-Object { $_.id -eq $Matches[1] } | Select-Object -First 1
        if (-not $sp) { throw $notFound }
        $granted = @($sp.Granted)
        if ($env:GESTIONACCES_DEMO_GRAPH -eq 'Revoked') { $granted = @($granted | Where-Object { $_ -notmatch '^(Mail|Calendars)\.|^full_access' }) }
        return @{ value = @($granted | ForEach-Object {
                    $role = $DemoRoles[$_]
                    $resource = $DemoSps | Where-Object { $_.id -eq $role[0] } | Select-Object -First 1
                    @{ appRoleId = $role[1]; resourceId = $resource.id; resourceDisplayName = $resource.displayName }
                })
        }
    }
    if ($Uri -match '/servicePrincipals/([0-9a-fA-F-]+)\?') {
        $sp = $DemoSps | Where-Object { $_.id -eq $Matches[1] } | Select-Object -First 1
        if ($sp) { return $sp } else { throw $notFound }
    }
    if ($Uri -match '/applications/([0-9a-fA-F-]+)\?') {
        $application = $DemoApplications[$Matches[1]]
        if ($application) { return $application } else { throw $notFound }
    }
    throw "Requête non simulée : $Uri"
}
'@

if ($GraphWorker) {
    try {
        . ([scriptblock]::Create($GraphScript))
        if ($Demo) { . ([scriptblock]::Create($GraphDemoScript)) }
        Invoke-GraphWorker -Action $GraphAction -Tenant $GraphTenant -Target $GraphResult -Owner $OwnerWindow -ParentId $GraphParent -IsDemo ([bool]$Demo)
        exit 0
    }
    catch {
        if ($GraphAction -eq 'Session' -and $GraphResult -and (Test-Path -LiteralPath $GraphResult)) {
            try {
                $detail = "$($_.Exception.Message)`r`n$($_.InvocationInfo.PositionMessage)`r`n$($_.ScriptStackTrace)"
                [System.IO.File]::WriteAllText((Join-Path $GraphResult 'worker-error.txt'), $detail, (New-Object System.Text.UTF8Encoding $false))
            }
            catch { }
        }
        exit 1
    }
}
#endregion

#region ---------- Moteur Exchange (exécuté dans un runspace dédié) ----------
$BackendScript = @'
$InformationPreference = 'Continue'

function Write-Cmd {
    param([string]$Text)
    Write-Information -MessageData $Text -Tags 'CMD'
}

function Format-Arg {
    param($Value)
    if ($Value -is [int]) { return [string]$Value }
    '"' + ([string]$Value -replace '"', '`"') + '"'
}

function Format-Params {
    param($Params)
    $text = ''
    foreach ($key in $Params.Keys) {
        $value = $Params[$key]
        if ($value -is [bool]) {
            if ($value) { $text += " -$key" } else { $text += " -${key}:`$false" }
        }
        elseif ($value -is [array]) {
            $text += " -$key " + ((@($value) | ForEach-Object { Format-Arg $_ }) -join ',')
        }
        else {
            $text += " -$key " + (Format-Arg $value)
        }
    }
    $text
}

function Get-AclErrorText {
    param($ErrorRecord)
    $message = [string]$ErrorRecord.Exception.Message
    if ($message -match "n'est pas reconnu|is not recognized as") {
        return "La session Exchange Online n'est pas active (ou a expiré). Déconnectez-vous puis reconnectez-vous."
    }
    if ($message -match '\|') { $message = ($message -split '\|')[-1] }
    $message.Trim()
}

# Point d'entrée unique appelé par l'interface : ne lève jamais d'exception.
function Invoke-AclCommand {
    param([string]$Name, [hashtable]$Arguments = @{})
    $ErrorActionPreference = 'Stop'
    try {
        $data = & $Name @Arguments
        [pscustomobject]@{ Ok = $true; Data = $data; Error = $null }
    }
    catch {
        [pscustomobject]@{ Ok = $false; Data = $null; Error = (Get-AclErrorText $_) }
    }
}

function ConvertTo-AclRecipient {
    param($Recipient)
    $name = if ($Recipient.DisplayName) { [string]$Recipient.DisplayName } else { [string]$Recipient.Name }
    [pscustomobject]@{
        Name                 = $name
        PrimarySmtpAddress   = [string]$Recipient.PrimarySmtpAddress
        RecipientTypeDetails = [string]$Recipient.RecipientTypeDetails
    }
}

function Get-AclEnvironment {
    $module = Get-Module -ListAvailable -Name ExchangeOnlineManagement | Sort-Object Version -Descending | Select-Object -First 1
    $canDisableWam = $false
    $canUseDevice = $false
    if ($module) {
        Import-Module ExchangeOnlineManagement -ErrorAction Stop
        $command = Get-Command Connect-ExchangeOnline
        $canDisableWam = $command.Parameters.ContainsKey('DisableWAM')
        $canUseDevice = $command.Parameters.ContainsKey('Device')
    }
    [pscustomobject]@{
        ModuleInstalled = [bool]$module
        ModuleVersion   = if ($module) { [string]$module.Version } else { $null }
        CanDisableWam   = $canDisableWam
        CanUseDevice    = $canUseDevice
        PSVersion       = $PSVersionTable.PSVersion.ToString()
        PSEdition       = [string]$PSVersionTable.PSEdition
    }
}

function Install-AclModule {
    $nuget = Get-PackageProvider -ListAvailable -Name NuGet -ErrorAction SilentlyContinue |
        Where-Object { $_.Version -ge [version]'2.8.5.201' }
    if (-not $nuget) {
        Write-Cmd 'Install-PackageProvider -Name NuGet -MinimumVersion 2.8.5.201 -Scope CurrentUser -Force'
        $null = Install-PackageProvider -Name NuGet -MinimumVersion 2.8.5.201 -Scope CurrentUser -Force -ErrorAction Stop
    }
    Write-Cmd 'Install-Module -Name ExchangeOnlineManagement -Scope CurrentUser -Force'
    Install-Module -Name ExchangeOnlineManagement -Scope CurrentUser -Force -AllowClobber -ErrorAction Stop
    Get-AclEnvironment
}

function Get-AclSession {
    $info = @(Get-ConnectionInformation) | Where-Object { $_.State -eq 'Connected' } | Select-Object -Last 1
    Write-Cmd 'Get-AcceptedDomain'
    $domains = @(Get-AcceptedDomain -ErrorAction Stop | ForEach-Object {
            [pscustomobject]@{ Name = [string]$_.DomainName; IsDefault = [bool]$_.Default; IsInitial = [bool]$_.InitialDomain }
        })
    $initial = ($domains | Where-Object { $_.IsInitial } | Select-Object -First 1).Name
    if (-not $initial) {
        $initial = ($domains | Where-Object { $_.Name -like '*.onmicrosoft.com' -and $_.Name -notlike '*.mail.onmicrosoft.com' } |
            Select-Object -First 1).Name
    }
    [pscustomobject]@{
        UserPrincipalName = [string]$info.UserPrincipalName
        TenantId          = [string]$info.TenantID
        Tenant            = $initial
        Domains           = $domains
    }
}

function Connect-AclTenant {
    param([string]$UserPrincipalName, [string]$Method = 'Default')
    if (-not $global:AclDemo) { Import-Module ExchangeOnlineManagement -ErrorAction Stop }
    $params = [ordered]@{ ShowBanner = $false }
    if ($UserPrincipalName) { $params.UserPrincipalName = $UserPrincipalName }
    if ($Method -eq 'Browser') { $params.DisableWAM = $true }
    if ($Method -eq 'Device') { $params.Device = $true }
    Write-Cmd ('Connect-ExchangeOnline' + (Format-Params $params))
    Connect-ExchangeOnline @params -ErrorAction Stop
    Get-AclSession
}

function Disconnect-AclTenant {
    Write-Cmd 'Disconnect-ExchangeOnline -Confirm:$false'
    Disconnect-ExchangeOnline -Confirm:$false -ErrorAction Stop
    $true
}

function Get-AclPolicies {
    Write-Cmd 'Get-ApplicationAccessPolicy'
    # Sur un tenant sans aucune politique, Exchange ne renvoie pas une liste vide mais une erreur
    # « objet 'OU=...\*' introuvable » (ManagementObjectNotFoundException) : c'est le cas « aucune politique ».
    try {
        $policies = @(Get-ApplicationAccessPolicy -ErrorAction Stop)
    }
    catch {
        $details = "$($_.Exception.Message) $($_.FullyQualifiedErrorId)"
        $notFound = $details -match 'ManagementObjectNotFound|couldn''t be found|introuvable' -and
            $details -notmatch 'is not recognized|n''est pas reconnu'
        if (-not $notFound) { throw }
        Write-Information -MessageData '(aucune politique dans ce tenant : Exchange répond « objet introuvable »)'
        $policies = @()
    }
    $policies | ForEach-Object {
        [pscustomobject]@{
            Identity         = [string]$_.Identity
            AppId            = [string]$_.AppId
            Description      = [string]$_.Description
            AccessRight      = [string]$_.AccessRight
            ScopeName        = [string]$_.ScopeName
            ScopeIdentity    = [string]$_.ScopeIdentity
            ScopeIdentityRaw = [string]$_.ScopeIdentityRaw
            IsValid          = $_.IsValid
        }
    }
}

function Resolve-AclGroup {
    param([string]$ScopeIdentityRaw, [string]$ScopeIdentity, [string]$ScopeName)
    $candidates = @()
    if ($ScopeIdentityRaw -match ';([0-9a-fA-F-]{36})$') { $candidates += $Matches[1] }
    $candidates += $ScopeIdentity, $ScopeName
    foreach ($id in ($candidates | Where-Object { $_ } | Select-Object -Unique)) {
        try {
            $group = Get-DistributionGroup -Identity $id -ErrorAction Stop
            Write-Cmd ('Get-DistributionGroup -Identity ' + (Format-Arg $id))
            return $group
        }
        catch { }
    }
    throw "Le groupe de portée « $ScopeName » est introuvable. Il a peut-être été supprimé ou renommé."
}

function Get-AclScope {
    param([string]$ScopeIdentityRaw, [string]$ScopeIdentity, [string]$ScopeName)
    $group = Resolve-AclGroup -ScopeIdentityRaw $ScopeIdentityRaw -ScopeIdentity $ScopeIdentity -ScopeName $ScopeName
    $groupId = [string]$group.PrimarySmtpAddress
    Write-Cmd ('Get-DistributionGroupMember -Identity ' + (Format-Arg $groupId) + ' -ResultSize Unlimited')
    $members = @(Get-DistributionGroupMember -Identity $groupId -ResultSize Unlimited -ErrorAction Stop |
            ForEach-Object { ConvertTo-AclRecipient $_ })
    [pscustomobject]@{
        Group   = [pscustomobject]@{ Name = [string]$group.Name; PrimarySmtpAddress = $groupId; Guid = [string]$group.Guid }
        Members = $members
    }
}

function Add-AclMembers {
    param([string]$Group, [string[]]$Members)
    foreach ($member in $Members) {
        Write-Cmd ('Add-DistributionGroupMember -Identity ' + (Format-Arg $Group) + ' -Member ' + (Format-Arg $member) + ' -BypassSecurityGroupManagerCheck')
        try {
            Add-DistributionGroupMember -Identity $Group -Member $member -BypassSecurityGroupManagerCheck -ErrorAction Stop
            [pscustomobject]@{ Address = $member; Ok = $true; Note = $null }
        }
        catch {
            if ($_.Exception.Message -match 'MemberAlreadyExists|already a member|déjà membre') {
                [pscustomobject]@{ Address = $member; Ok = $true; Note = 'déjà membre' }
            }
            else {
                [pscustomobject]@{ Address = $member; Ok = $false; Note = (Get-AclErrorText $_) }
            }
        }
    }
}

function Remove-AclMembers {
    param([string]$Group, [string[]]$Members)
    foreach ($member in $Members) {
        Write-Cmd ('Remove-DistributionGroupMember -Identity ' + (Format-Arg $Group) + ' -Member ' + (Format-Arg $member) + ' -BypassSecurityGroupManagerCheck -Confirm:$false')
        try {
            Remove-DistributionGroupMember -Identity $Group -Member $member -BypassSecurityGroupManagerCheck -Confirm:$false -ErrorAction Stop
            [pscustomobject]@{ Address = $member; Ok = $true; Note = $null }
        }
        catch {
            if ($_.Exception.Message -match 'MemberNotFound|isn''t a member|n''est pas membre') {
                [pscustomobject]@{ Address = $member; Ok = $true; Note = 'n''était plus membre' }
            }
            else {
                [pscustomobject]@{ Address = $member; Ok = $false; Note = (Get-AclErrorText $_) }
            }
        }
    }
}

function Test-AclAccess {
    param([string]$AppId, [string[]]$Identities)
    foreach ($identity in $Identities) {
        Write-Cmd ('Test-ApplicationAccessPolicy -Identity ' + (Format-Arg $identity) + ' -AppId ' + (Format-Arg $AppId))
        try {
            $result = Test-ApplicationAccessPolicy -Identity $identity -AppId $AppId -ErrorAction Stop
            $raw = [string]$result.AccessCheckResult
            $state = if ($raw -match '^(Granted|Accord)') { 'Granted' } elseif ($raw -match '^(Denied|Refus)') { 'Denied' } else { 'Unknown' }
            [pscustomobject]@{ Identity = $identity; State = $state; Raw = $raw; Error = $null }
        }
        catch {
            [pscustomobject]@{ Identity = $identity; State = 'Error'; Raw = $null; Error = (Get-AclErrorText $_) }
        }
    }
}

function Find-AclMailboxes {
    param([string]$Query, [string]$Kind = 'Shared', [int]$Limit = 200)
    $types = switch ($Kind) {
        'Shared' { @('SharedMailbox') }
        'User' { @('UserMailbox') }
        default { @('SharedMailbox', 'UserMailbox', 'RoomMailbox', 'EquipmentMailbox') }
    }
    $params = [ordered]@{}
    if ($Query) { $params.Anr = $Query }
    $params.RecipientTypeDetails = $types
    $params.ResultSize = $Limit
    Write-Cmd ('Get-Mailbox' + (Format-Params $params))
    $items = @(Get-Mailbox @params -WarningAction SilentlyContinue -ErrorAction Stop |
            ForEach-Object { ConvertTo-AclRecipient $_ } | Sort-Object Name)
    [pscustomobject]@{ Items = $items; Truncated = ($items.Count -ge $Limit) }
}

function Get-AclGroupChoices {
    Write-Cmd 'Get-DistributionGroup -RecipientTypeDetails MailUniversalSecurityGroup -ResultSize 1000'
    @(Get-DistributionGroup -RecipientTypeDetails MailUniversalSecurityGroup -ResultSize 1000 -WarningAction SilentlyContinue -ErrorAction Stop) |
        Sort-Object Name | ForEach-Object {
            [pscustomobject]@{
                Name               = [string]$_.Name
                PrimarySmtpAddress = [string]$_.PrimarySmtpAddress
                Label              = "$($_.Name)   ·   $($_.PrimarySmtpAddress)"
            }
        }
}

function New-AclScopeGroup {
    param([string]$GroupName, [string]$Alias, [string]$PrimarySmtpAddress, [bool]$HideFromAddressLists)
    $groupParams = [ordered]@{ Name = $GroupName; Alias = $Alias; Type = 'Security'; PrimarySmtpAddress = $PrimarySmtpAddress }
    Write-Cmd ('New-DistributionGroup' + (Format-Params $groupParams))
    $null = New-DistributionGroup @groupParams -ErrorAction Stop
    if ($HideFromAddressLists) {
        Write-Cmd ('Set-DistributionGroup -Identity ' + (Format-Arg $PrimarySmtpAddress) + ' -HiddenFromAddressListsEnabled $true')
        try { Set-DistributionGroup -Identity $PrimarySmtpAddress -HiddenFromAddressListsEnabled $true -ErrorAction Stop }
        catch { Write-Warning "Groupe créé, mais il n'a pas pu être masqué du carnet d'adresses : $(Get-AclErrorText $_)" }
    }
}

function New-AclPolicy {
    param(
        [string]$AppId, [string]$Description, [string]$AccessRight, [string]$GroupMode,
        [string]$GroupName, [string]$Alias, [string]$PrimarySmtpAddress, [bool]$HideFromAddressLists,
        [string]$ExistingGroup, [int]$RetryDelaySeconds = 10
    )
    if ($GroupMode -eq 'New') {
        New-AclScopeGroup -GroupName $GroupName -Alias $Alias -PrimarySmtpAddress $PrimarySmtpAddress -HideFromAddressLists $HideFromAddressLists
        $scope = $PrimarySmtpAddress
    }
    else {
        $scope = $ExistingGroup
        Write-Cmd ('Get-Recipient -Identity ' + (Format-Arg $scope))
        $recipient = Get-Recipient -Identity $scope -ErrorAction Stop
        if (-not $recipient.IsValidSecurityPrincipal) {
            throw "« $($recipient.Name) » est de type $($recipient.RecipientTypeDetails) : ce n'est pas un groupe de sécurité valide (IsValidSecurityPrincipal = False). Choisissez un groupe de sécurité à extension messagerie."
        }
    }

    $policyParams = [ordered]@{ AppId = $AppId; PolicyScopeGroupId = $scope; AccessRight = $AccessRight; Description = $Description }
    $attempt = 0
    while ($true) {
        $attempt++
        Write-Cmd ('New-ApplicationAccessPolicy' + (Format-Params $policyParams))
        try {
            $policy = New-ApplicationAccessPolicy @policyParams -ErrorAction Stop
            break
        }
        catch {
            $reason = Get-AclErrorText $_
            if ($GroupMode -ne 'New') { throw $reason }
            if ($attempt -ge 4) {
                throw "Le groupe « $GroupName » a été créé, mais la politique n'a pas pu l'être : $reason Réessayez dans quelques minutes en choisissant « Utiliser un groupe existant »."
            }
            Write-Warning "Le nouveau groupe n'est peut-être pas encore répliqué ($reason). Nouvel essai dans $RetryDelaySeconds s…"
            Start-Sleep -Seconds $RetryDelaySeconds
        }
    }
    [pscustomobject]@{ Identity = [string]$policy.Identity; AppId = [string]$policy.AppId; ScopeName = [string]$policy.ScopeName }
}

function Remove-AclPolicy {
    param([string]$Identity)
    Write-Cmd ('Remove-ApplicationAccessPolicy -Identity ' + (Format-Arg $Identity) + ' -Confirm:$false')
    Remove-ApplicationAccessPolicy -Identity $Identity -Confirm:$false -ErrorAction Stop
    $true
}

# ---------- RBAC for Applications ----------

# Inventaire complet pour la liste de gauche. Un échec côté RBAC ne masque pas les politiques ACL.
function Get-AclInventory {
    $policies = @(Get-AclPolicies)
    $rbac = @()
    $rbacError = $null
    try { $rbac = @(Get-RbacApps) }
    catch { $rbacError = Get-AclErrorText $_ }
    [pscustomobject]@{ Policies = $policies; Rbac = $rbac; RbacError = $rbacError }
}

# Extrait le DN du groupe d'un filtre de portée du type « MemberOfGroup -eq '<DN>' » (seule forme gérée par l'app).
function Get-RbacGroupDn {
    param([string]$Filter)
    if ($Filter -match "^\s*\(*\s*MemberOfGroup\s+-eq\s+(?:'((?:[^']|'')+)'|""([^""]+)"")\s*\)*\s*$") {
        if ($Matches[1]) { return ($Matches[1] -replace "''", "'") }
        return $Matches[2]
    }
    $null
}

function Get-RbacPropertyText {
    param($Object, [string[]]$Names)
    foreach ($name in $Names) {
        $property = $Object.PSObject.Properties[$name]
        if ($property -and $property.Value) {
            $text = [string]$property.Value
            if ($text) { return $text }
        }
    }
    $null
}

# La documentation ne décrit pas les propriétés de portée d'une attribution d'application : lecture défensive.
function Get-RbacScopeInfo {
    param($Assignment, [hashtable]$ScopesByName)
    $group = Get-RbacPropertyText $Assignment @('RecipientGroupScope')
    $au = Get-RbacPropertyText $Assignment @('RecipientAdministrativeUnitScope')
    $custom = Get-RbacPropertyText $Assignment @('CustomResourceScope', 'CustomRecipientWriteScope')
    $writeScope = Get-RbacPropertyText $Assignment @('RecipientWriteScope')
    if ($group) {
        return [pscustomobject]@{ Kind = 'Group'; Name = $group; Filter = $null; GroupId = $group }
    }
    if ($au -or $writeScope -match 'AdministrativeUnit') {
        $name = if ($au) { $au } else { $custom }
        return [pscustomobject]@{ Kind = 'AU'; Name = $name; Filter = $null; GroupId = $null }
    }
    if ($custom) {
        $scope = $ScopesByName[$custom]
        $filter = if ($scope) { [string]$scope.RecipientFilter } else { $null }
        return [pscustomobject]@{ Kind = 'Custom'; Name = $custom; Filter = $filter; GroupId = (Get-RbacGroupDn $filter) }
    }
    [pscustomobject]@{ Kind = 'Org'; Name = $null; Filter = $null; GroupId = $null }
}

function Get-RbacApps {
    if (-not (Get-Command Get-ServicePrincipal -ErrorAction SilentlyContinue)) {
        throw "Les cmdlets RBAC for Applications (Get-ServicePrincipal…) ne sont pas disponibles pour ce compte : il faut le rôle Exchange Administrator ou Organization Management."
    }
    Write-Cmd 'Get-ServicePrincipal'
    $principals = @(Get-ServicePrincipal -ErrorAction Stop)
    if (-not $principals.Count) { return }

    try {
        Write-Cmd 'Get-ManagementRoleAssignment -RoleAssigneeType ServicePrincipal'
        $assignments = @(Get-ManagementRoleAssignment -RoleAssigneeType ServicePrincipal -ErrorAction Stop)
    }
    catch {
        Write-Information -MessageData '(filtre -RoleAssigneeType refusé : lecture de toutes les attributions puis filtrage local)'
        Write-Cmd "Get-ManagementRoleAssignment | Where-Object { `$_.RoleAssigneeType -eq 'ServicePrincipal' }"
        $assignments = @(Get-ManagementRoleAssignment -ErrorAction Stop | Where-Object { [string]$_.RoleAssigneeType -eq 'ServicePrincipal' })
    }

    $scopesByName = @{}
    $needScopes = @($assignments | Where-Object { Get-RbacPropertyText $_ @('CustomResourceScope', 'CustomRecipientWriteScope') }).Count
    if ($needScopes) {
        Write-Cmd 'Get-ManagementScope'
        foreach ($scope in @(Get-ManagementScope -ErrorAction Stop)) { $scopesByName[[string]$scope.Name] = $scope }
    }

    foreach ($sp in $principals) {
        $objectId = [string]$sp.ObjectId
        $keys = @($objectId, [string]$sp.AppId, [string]$sp.DisplayName, [string]$sp.Identity, [string]$sp.Name) | Where-Object { $_ }
        $roles = @($assignments | Where-Object { $keys -contains [string]$_.RoleAssigneeName -or $keys -contains [string]$_.RoleAssignee } | ForEach-Object {
                $info = Get-RbacScopeInfo $_ $scopesByName
                [pscustomobject]@{
                    Name        = [string]$_.Name
                    Role        = [string]$_.Role
                    ScopeKind   = $info.Kind
                    ScopeName   = $info.Name
                    ScopeFilter = $info.Filter
                    GroupId     = $info.GroupId
                }
            })
        $identity = if ([string]$sp.Identity) { [string]$sp.Identity } else { $objectId }
        [pscustomobject]@{
            Identity    = $identity
            ObjectId    = $objectId
            AppId       = [string]$sp.AppId
            DisplayName = [string]$sp.DisplayName
            Roles       = $roles
        }
    }
}

function Test-RbacAccess {
    param([string]$Identity, [string[]]$Identities)
    foreach ($mailbox in $Identities) {
        Write-Cmd ('Test-ServicePrincipalAuthorization -Identity ' + (Format-Arg $Identity) + ' -Resource ' + (Format-Arg $mailbox))
        try {
            $rows = @(Test-ServicePrincipalAuthorization -Identity $Identity -Resource $mailbox -ErrorAction Stop | ForEach-Object {
                    [pscustomobject]@{ Role = ([string]$_.RoleName -replace '^Application ', ''); InScope = [string]$_.InScope }
                })
            $inside = @($rows | Where-Object { $_.InScope -eq 'True' }).Count
            $outside = @($rows | Where-Object { $_.InScope -eq 'False' }).Count
            $state = if (-not $rows.Count) { 'Denied' }
            elseif ($inside -eq $rows.Count) { 'Granted' }
            elseif ($outside -eq $rows.Count) { 'Denied' }
            elseif ($inside) { 'Partial' }
            else { 'Unknown' }
            $raw = if (-not $rows.Count) { 'aucun rôle RBAC attribué' } else {
                ($rows | ForEach-Object {
                        $row = $_
                        $where = switch ($row.InScope) { 'True' { 'dans la portée' } 'False' { 'hors portée' } default { $row.InScope } }
                        "$($row.Role) : $where"
                    }) -join ' ; '
            }
            [pscustomobject]@{ Identity = $mailbox; State = $state; Raw = $raw; Error = $null }
        }
        catch {
            [pscustomobject]@{ Identity = $mailbox; State = 'Error'; Raw = $null; Error = (Get-AclErrorText $_) }
        }
    }
}

# Crée (ou réutilise) le principal de service, le groupe, la portée de gestion, puis attribue le rôle.
function New-RbacConfig {
    param(
        [string]$AppId, [string]$ObjectId, [string]$DisplayName, [string]$Role, [string]$GroupMode,
        [string]$GroupName, [string]$Alias, [string]$PrimarySmtpAddress, [bool]$HideFromAddressLists,
        [string]$ExistingGroup, [int]$RetryDelaySeconds = 10
    )
    # Vérification d'abord : rien n'est créé si l'ID d'objet ne correspond pas au principal déjà enregistré.
    Write-Cmd 'Get-ServicePrincipal'
    $sp = @(Get-ServicePrincipal -ErrorAction Stop) | Where-Object { [string]$_.AppId -eq $AppId } | Select-Object -First 1
    if ($sp -and $ObjectId -and [string]$sp.ObjectId -ne $ObjectId) {
        throw "Cette application est déjà enregistrée dans Exchange avec l'ID d'objet $($sp.ObjectId), différent de celui saisi ($ObjectId). Vérifiez que vous avez copié l'ID d'objet depuis Entra › Applications d'entreprise (et non depuis Inscriptions d'applications)."
    }

    $created = $false
    if ($GroupMode -eq 'New') {
        New-AclScopeGroup -GroupName $GroupName -Alias $Alias -PrimarySmtpAddress $PrimarySmtpAddress -HideFromAddressLists $HideFromAddressLists
        $groupId = $PrimarySmtpAddress
        $created = $true
    }
    else { $groupId = $ExistingGroup }

    $attempt = 0
    while ($true) {
        $attempt++
        Write-Cmd ('Get-DistributionGroup -Identity ' + (Format-Arg $groupId))
        try { $group = Get-DistributionGroup -Identity $groupId -ErrorAction Stop; break }
        catch {
            if (-not $created -or $attempt -ge 4) { throw }
            Write-Warning "Le nouveau groupe n'est pas encore visible ($(Get-AclErrorText $_)). Nouvel essai dans $RetryDelaySeconds s…"
            Start-Sleep -Seconds $RetryDelaySeconds
        }
    }
    $dn = [string]$group.DistinguishedName
    if (-not $dn) { throw "Le nom unique (DistinguishedName) du groupe « $($group.Name) » n'a pas pu être lu." }

    Write-Cmd 'Get-ManagementScope'
    $scopes = @(Get-ManagementScope -ErrorAction Stop)
    # Une portée exclusive ne restreint pas les applications : elle n'est jamais réutilisée.
    $scope = $scopes | Where-Object { [string]$_.Exclusive -ne 'True' -and (Get-RbacGroupDn ([string]$_.RecipientFilter)) -eq $dn } | Select-Object -First 1
    if ($scope) {
        $scopeName = [string]$scope.Name
        Write-Information -MessageData "(portée de gestion existante réutilisée : $scopeName)"
    }
    else {
        $base = 'Scope_' + ([string]$group.Name -replace '[^A-Za-z0-9_-]', '_')
        if ($base.Length -gt 58) { $base = $base.Substring(0, 58) }
        $names = @($scopes | ForEach-Object { [string]$_.Name })
        $scopeName = $base
        $suffix = 2
        while ($names -contains $scopeName) { $scopeName = "${base}_$suffix"; $suffix++ }
        $scopeParams = [ordered]@{ Name = $scopeName; RecipientRestrictionFilter = "MemberOfGroup -eq '$($dn -replace "'", "''")'" }
        Write-Cmd ('New-ManagementScope' + (Format-Params $scopeParams))
        $null = New-ManagementScope @scopeParams -ErrorAction Stop
        $created = $true
    }

    if ($sp) { Write-Information -MessageData '(principal de service déjà enregistré dans Exchange : réutilisé)' }
    else {
        $spParams = [ordered]@{ AppId = $AppId; ObjectId = $ObjectId }
        if ($DisplayName) { $spParams.DisplayName = $DisplayName }
        Write-Cmd ('New-ServicePrincipal' + (Format-Params $spParams))
        $sp = New-ServicePrincipal @spParams -ErrorAction Stop
        $created = $true
    }
    $app = if ([string]$sp.ObjectId) { [string]$sp.ObjectId } else { $ObjectId }

    $assignParams = [ordered]@{ App = $app; Role = $Role; CustomResourceScope = $scopeName }
    $attempt = 0
    while ($true) {
        $attempt++
        Write-Cmd ('New-ManagementRoleAssignment' + (Format-Params $assignParams))
        try { $null = New-ManagementRoleAssignment @assignParams -ErrorAction Stop; break }
        catch {
            $reason = Get-AclErrorText $_
            if (-not $created -or $attempt -ge 4) {
                if ($created) { throw "Les éléments préalables ont été créés, mais le rôle n'a pas pu être attribué : $reason Réessayez dans quelques minutes : ils seront réutilisés." }
                throw $reason
            }
            Write-Warning "Les objets créés ne sont peut-être pas encore répliqués ($reason). Nouvel essai dans $RetryDelaySeconds s…"
            Start-Sleep -Seconds $RetryDelaySeconds
        }
    }
    [pscustomobject]@{ AppId = $AppId; ObjectId = $app; ScopeName = $scopeName; GroupName = [string]$group.Name; Role = $Role }
}

function Add-RbacRole {
    param([string]$App, [string]$Role, [string]$ScopeKind, [string]$ScopeName)
    $params = [ordered]@{ App = $App; Role = $Role }
    switch ($ScopeKind) {
        'Custom' { $params.CustomResourceScope = $ScopeName }
        'Group' { $params.RecipientGroupScope = $ScopeName }
        'AU' { $params.RecipientAdministrativeUnitScope = $ScopeName }
        default { throw "Portée « $ScopeKind » non prise en charge : l'app n'attribue pas de rôle sur toute l'organisation." }
    }
    Write-Cmd ('New-ManagementRoleAssignment' + (Format-Params $params))
    $null = New-ManagementRoleAssignment @params -ErrorAction Stop
    $true
}

function Remove-RbacRole {
    param([string]$Name)
    Write-Cmd ('Remove-ManagementRoleAssignment -Identity ' + (Format-Arg $Name) + ' -Confirm:$false')
    Remove-ManagementRoleAssignment -Identity $Name -Confirm:$false -ErrorAction Stop
    $true
}

# Retire les rôles puis le principal de service ; le groupe et les portées de gestion sont conservés.
function Remove-RbacApp {
    param([string]$Identity, [string[]]$Assignments)
    foreach ($name in @($Assignments | Where-Object { $_ })) { $null = Remove-RbacRole -Name $name }
    Write-Cmd ('Remove-ServicePrincipal -Identity ' + (Format-Arg $Identity) + ' -Confirm:$false')
    Remove-ServicePrincipal -Identity $Identity -Confirm:$false -ErrorAction Stop
    $true
}
'@
#endregion

#region ---------- Mode démo : remplace les cmdlets Exchange par des données fictives ----------
$DemoScript = @'
$global:AclDemo = $true

function Wait-Demo { param([int]$Min = 250, [int]$Max = 700) Start-Sleep -Milliseconds (Get-Random -Minimum $Min -Maximum $Max) }

function Stop-Demo {
    param([string]$Type, [string]$Message)
    throw ('Ex{0:X6}|Microsoft.Exchange.Configuration.Tasks.{1}|{2}' -f (Get-Random -Maximum 0xFFFFFF), $Type, $Message)
}

function New-DemoMailbox {
    param([string]$Name, [string]$Smtp, [string]$Type)
    [pscustomobject]@{
        Name = $Name; DisplayName = $Name; Alias = ($Smtp -split '@')[0]; PrimarySmtpAddress = $Smtp
        RecipientTypeDetails = $Type; Guid = [guid]::NewGuid().ToString(); IsValidSecurityPrincipal = ($Type -eq 'UserMailbox'); IsGroup = $false
    }
}

function New-DemoGroup {
    param([string]$Name, [string]$Alias, [string]$Smtp, [string[]]$Members = @())
    $list = New-Object System.Collections.ArrayList
    foreach ($m in $Members) { [void]$list.Add($m) }
    [pscustomobject]@{
        Name = $Name; DisplayName = $Name; Alias = $Alias; PrimarySmtpAddress = $Smtp; Guid = [guid]::NewGuid().ToString()
        RecipientTypeDetails = 'MailUniversalSecurityGroup'; IsValidSecurityPrincipal = $true; IsGroup = $true
        Members = $list; Hidden = $true
        DistinguishedName = "CN=$Name,OU=contoso-demo.onmicrosoft.com,OU=Microsoft Exchange Hosted Organizations,DC=DEMO,DC=PROD,DC=OUTLOOK,DC=COM"
    }
}

function New-DemoPolicy {
    param([string]$AppId, $Group, [string]$AccessRight, [string]$Description)
    [pscustomobject]@{
        Identity = "a1b2c3d4-0000-4000-8000-00000000demo\${AppId}:S-1-5-21-0-0-0-$(Get-Random -Maximum 99999);$($Group.Guid)"
        AppId = $AppId; ScopeName = $Group.Name; ScopeIdentity = $Group.Name
        ScopeIdentityRaw = "S-1-5-21-0-0-0-$(Get-Random -Maximum 99999);$($Group.Guid)"
        Description = $Description; AccessRight = $AccessRight; IsValid = $true
    }
}

$global:DemoStore = @{ Connected = $false; Upn = $null }
$DemoStore.Domains = @(
    [pscustomobject]@{ DomainName = 'contoso-demo.onmicrosoft.com'; Default = $false; InitialDomain = $true },
    [pscustomobject]@{ DomainName = 'contoso.fr'; Default = $true; InitialDomain = $false },
    [pscustomobject]@{ DomainName = 'fabrikam-hotels.com'; Default = $false; InitialDomain = $false }
)
$DemoStore.Mailboxes = New-Object System.Collections.ArrayList
@(
    @('Accueil Contoso', 'accueil@contoso.fr', 'SharedMailbox'),
    @('Contact Contoso', 'contact@contoso.fr', 'SharedMailbox'),
    @('Comptabilité', 'compta@contoso.fr', 'SharedMailbox'),
    @('Support client', 'support@contoso.fr', 'SharedMailbox'),
    @('Ressources humaines', 'rh@contoso.fr', 'SharedMailbox'),
    @('Réservations Fabrikam', 'reservations@fabrikam-hotels.com', 'SharedMailbox'),
    @('Contact Fabrikam', 'contact@fabrikam-hotels.com', 'SharedMailbox'),
    @('Alice Martin', 'alice.martin@contoso.fr', 'UserMailbox'),
    @('Bruno Leroy', 'bruno.leroy@contoso.fr', 'UserMailbox'),
    @('Chloé Dubois', 'chloe.dubois@contoso.fr', 'UserMailbox'),
    @('Direction', 'direction@contoso.fr', 'UserMailbox'),
    @('Salle Atlas', 'salle.atlas@contoso.fr', 'RoomMailbox'),
    @('Vidéoprojecteur 1', 'projecteur1@contoso.fr', 'EquipmentMailbox')
) | ForEach-Object { [void]$DemoStore.Mailboxes.Add((New-DemoMailbox $_[0] $_[1] $_[2])) }

$DemoStore.Groups = New-Object System.Collections.ArrayList
$gAgent = New-DemoGroup 'ACL_AgentIA_BoitesPartagees' 'ACLAgentIABoitesPartagees' 'ACLAgentIABoitesPartagees@contoso-demo.onmicrosoft.com' @('contact@contoso.fr', 'reservations@fabrikam-hotels.com', 'support@contoso.fr')
$gBackup = New-DemoGroup 'ACL_Sauvegarde_Exclusions' 'ACLSauvegardeExclusions' 'ACLSauvegardeExclusions@contoso-demo.onmicrosoft.com' @('direction@contoso.fr', 'rh@contoso.fr')
$gArchive = New-DemoGroup 'ACL_Archivage' 'ACLArchivage' 'ACLArchivage@contoso-demo.onmicrosoft.com'
$gGraph = New-DemoGroup 'RBAC_ArchivageGraph' 'RBACArchivageGraph' 'RBACArchivageGraph@contoso-demo.onmicrosoft.com' @('compta@contoso.fr', 'accueil@contoso.fr')
foreach ($g in @($gAgent, $gBackup, $gArchive, $gGraph)) { [void]$DemoStore.Groups.Add($g) }

$DemoStore.Policies = New-Object System.Collections.ArrayList
[void]$DemoStore.Policies.Add((New-DemoPolicy '3f2a9c1e-7b44-4d0a-9e61-2c8d5f0b7a13' $gAgent 'RestrictAccess' 'Agent IA – Boîtes partagées'))
[void]$DemoStore.Policies.Add((New-DemoPolicy '8b1d6e02-55c3-4f9a-b2e7-91a4c3d0f6e8' $gBackup 'DenyAccess' 'Outil de sauvegarde'))

# RBAC for Applications : principaux de service, portées de gestion et attributions de rôles.
$DemoStore.ServicePrincipals = New-Object System.Collections.ArrayList
$DemoStore.Scopes = New-Object System.Collections.ArrayList
$DemoStore.Assignments = New-Object System.Collections.ArrayList
function New-DemoServicePrincipal {
    param([string]$AppId, [string]$ObjectId, [string]$DisplayName)
    $name = if ($DisplayName) { $DisplayName } else { $AppId }
    [pscustomobject]@{ Identity = $ObjectId; Name = $name; DisplayName = $name; AppId = $AppId; ObjectId = $ObjectId }
}
function New-DemoAssignment {
    param($Principal, [string]$Role, [string]$Scope)
    $base = "$Role-$($Principal.DisplayName)"
    $name = $base
    $i = 2
    while (@($DemoStore.Assignments | Where-Object { $_.Name -eq $name }).Count) { $name = "$base-$i"; $i++ }
    [pscustomobject]@{
        Name = $name; Identity = $name; Role = $Role; RoleAssignee = $Principal.ObjectId; RoleAssigneeName = $Principal.ObjectId
        RoleAssigneeType = 'ServicePrincipal'; CustomResourceScope = $Scope; RecipientWriteScope = 'CustomRecipientScope'; Enabled = $true
    }
}
$spGraph = New-DemoServicePrincipal 'c7e4a2b9-1d3f-4e8a-9b6c-5f0d2e7a8c41' 'e91b3c57-2a64-4f1d-8c0e-7b5a9d2f6e13' 'Archivage Graph'
[void]$DemoStore.ServicePrincipals.Add($spGraph)
[void]$DemoStore.Scopes.Add([pscustomobject]@{ Name = 'Scope_RBAC_ArchivageGraph'; RecipientFilter = "MemberOfGroup -eq '$($gGraph.DistinguishedName)'"; Exclusive = $false; ScopeRestrictionType = 'RecipientScope' })
[void]$DemoStore.Assignments.Add((New-DemoAssignment $spGraph 'Application Mail.Read' 'Scope_RBAC_ArchivageGraph'))

function Find-DemoRecipient {
    param([string]$Id)
    @($DemoStore.Mailboxes) + @($DemoStore.Groups) | Where-Object {
        $_.PrimarySmtpAddress -eq $Id -or $_.Name -eq $Id -or $_.DisplayName -eq $Id -or $_.Alias -eq $Id -or $_.Guid -eq $Id -or
        ($_.DistinguishedName -and $_.DistinguishedName -eq $Id)
    } | Select-Object -First 1
}
function Find-DemoPrincipal {
    param([string]$Id)
    $sp = $DemoStore.ServicePrincipals | Where-Object { $_.ObjectId -eq $Id -or $_.AppId -eq $Id -or $_.DisplayName -eq $Id -or $_.Identity -eq $Id } | Select-Object -First 1
    if (-not $sp) { Stop-Demo 'ManagementObjectNotFoundException' "Le principal de service « $Id » est introuvable." }
    $sp
}
function Find-DemoGroup {
    param([string]$Id)
    $r = Find-DemoRecipient $Id
    if (-not $r -or -not $r.IsGroup) { Stop-Demo 'ManagementObjectNotFoundException' "L'opération n'a pas pu être effectuée car l'objet « $Id » est introuvable." }
    $r
}
function Assert-DemoConnected {
    if (-not $DemoStore.Connected) { throw "Le terme « Get-ApplicationAccessPolicy » n'est pas reconnu comme nom d'applet de commande." }
}

function Get-AclEnvironment {
    Start-Sleep -Milliseconds 500
    [pscustomobject]@{ ModuleInstalled = $true; ModuleVersion = 'démo'; CanDisableWam = $true; CanUseDevice = $true; PSVersion = $PSVersionTable.PSVersion.ToString(); PSEdition = [string]$PSVersionTable.PSEdition }
}
function Install-AclModule { Get-AclEnvironment }

function Connect-ExchangeOnline {
    [CmdletBinding()] param([string]$UserPrincipalName, [switch]$ShowBanner, [switch]$DisableWAM, [switch]$Device)
    if ($Device) { Write-Host 'Démo : ouvrez https://microsoft.com/devicelogin et saisissez le code ABCD-EFGH.' }
    Start-Sleep -Milliseconds 1200
    $DemoStore.Connected = $true
    $DemoStore.Upn = if ($UserPrincipalName) { $UserPrincipalName } else { 'admin@contoso-demo.onmicrosoft.com' }
}
function Disconnect-ExchangeOnline { [CmdletBinding(SupportsShouldProcess = $true)] param() Wait-Demo; $DemoStore.Connected = $false }
function Get-ConnectionInformation { [pscustomobject]@{ State = 'Connected'; UserPrincipalName = $DemoStore.Upn; TenantID = '00000000-0000-0000-0000-000000000000' } }
function Get-AcceptedDomain { [CmdletBinding()] param() Assert-DemoConnected; Wait-Demo; $DemoStore.Domains }

function Get-ApplicationAccessPolicy {
    [CmdletBinding()] param([string]$Identity)
    Assert-DemoConnected; Wait-Demo 400 900
    # Reproduit le comportement réel d'Exchange quand le tenant n'a aucune politique.
    if (-not $DemoStore.Policies.Count) {
        Stop-Demo 'ManagementObjectNotFoundException' "Impossible d'effectuer l'opération, car l'objet 'OU=contoso-demo.onmicrosoft.com,OU=Microsoft Exchange Hosted Organizations,DC=DEMO,DC=PROD,DC=OUTLOOK,DC=COM\*' est introuvable sur 'DEMO01DC001.PROD.OUTLOOK.COM'."
    }
    @($DemoStore.Policies)
}
function New-ApplicationAccessPolicy {
    [CmdletBinding()] param([string]$AppId, [string]$PolicyScopeGroupId, [string]$AccessRight, [string]$Description)
    Assert-DemoConnected; Wait-Demo
    $g = Find-DemoGroup $PolicyScopeGroupId
    if (@($DemoStore.Policies | Where-Object { $_.AppId -eq $AppId -and $_.ScopeName -eq $g.Name }).Count) {
        Stop-Demo 'ADObjectAlreadyExistsException' "Une politique existe déjà pour l'application $AppId et le groupe $($g.Name)."
    }
    $p = New-DemoPolicy $AppId $g $AccessRight $Description
    [void]$DemoStore.Policies.Add($p)
    $p
}
function Remove-ApplicationAccessPolicy {
    [CmdletBinding(SupportsShouldProcess = $true)] param([string]$Identity)
    Assert-DemoConnected; Wait-Demo
    $keep = @($DemoStore.Policies | Where-Object { $_.Identity -ne $Identity })
    if ($keep.Count -eq $DemoStore.Policies.Count) { Stop-Demo 'ManagementObjectNotFoundException' "La politique « $Identity » est introuvable." }
    $DemoStore.Policies = New-Object System.Collections.ArrayList
    foreach ($p in $keep) { [void]$DemoStore.Policies.Add($p) }
}
function Test-ApplicationAccessPolicy {
    [CmdletBinding()] param([string]$Identity, [string]$AppId)
    Assert-DemoConnected; Wait-Demo 120 300
    $mbx = $DemoStore.Mailboxes | Where-Object { $_.PrimarySmtpAddress -eq $Identity -or $_.Name -eq $Identity -or $_.Alias -eq $Identity } | Select-Object -First 1
    if (-not $mbx) { Stop-Demo 'ManagementObjectNotFoundException' "La boîte aux lettres « $Identity » est introuvable." }
    $policies = @($DemoStore.Policies | Where-Object { $_.AppId -eq $AppId })
    $granted = $true
    $restrict = @($policies | Where-Object { $_.AccessRight -eq 'RestrictAccess' })
    if ($restrict.Count) {
        $granted = [bool](@($restrict | Where-Object { (Find-DemoGroup $_.ScopeName).Members -contains $mbx.PrimarySmtpAddress }).Count)
    }
    foreach ($p in @($policies | Where-Object { $_.AccessRight -eq 'DenyAccess' })) {
        if ((Find-DemoGroup $p.ScopeName).Members -contains $mbx.PrimarySmtpAddress) { $granted = $false }
    }
    [pscustomobject]@{ AppId = $AppId; Mailbox = $mbx.Guid; AccessCheckResult = $(if ($granted) { 'Accordé' } else { 'Refusé' }) }
}

function Get-DistributionGroup {
    [CmdletBinding()] param([string]$Identity, [string[]]$RecipientTypeDetails, $ResultSize)
    Assert-DemoConnected; Wait-Demo
    if ($Identity) { return (Find-DemoGroup $Identity) }
    @($DemoStore.Groups | Where-Object { -not $RecipientTypeDetails -or $RecipientTypeDetails -contains $_.RecipientTypeDetails })
}
function New-DistributionGroup {
    [CmdletBinding()] param([string]$Name, [string]$Alias, [string]$Type, [string]$PrimarySmtpAddress)
    Assert-DemoConnected; Wait-Demo 500 900
    if (Find-DemoRecipient $Name) { Stop-Demo 'ADObjectAlreadyExistsException' "Le nom « $Name » est déjà utilisé par un autre objet." }
    if (Find-DemoRecipient $PrimarySmtpAddress) { Stop-Demo 'ProxyAddressExistsException' "L'adresse « $PrimarySmtpAddress » est déjà utilisée." }
    $g = New-DemoGroup $Name $Alias $PrimarySmtpAddress
    $g.Hidden = $false
    [void]$DemoStore.Groups.Add($g)
    $g
}
function Set-DistributionGroup {
    [CmdletBinding()] param([string]$Identity, [bool]$HiddenFromAddressListsEnabled)
    Assert-DemoConnected; Wait-Demo
    (Find-DemoGroup $Identity).Hidden = $HiddenFromAddressListsEnabled
}
function Get-DistributionGroupMember {
    [CmdletBinding()] param([string]$Identity, $ResultSize)
    Assert-DemoConnected; Wait-Demo 400 900
    $g = Find-DemoGroup $Identity
    foreach ($smtp in $g.Members) { $DemoStore.Mailboxes | Where-Object { $_.PrimarySmtpAddress -eq $smtp } | Select-Object -First 1 }
}
function Add-DistributionGroupMember {
    [CmdletBinding()] param([string]$Identity, [string]$Member, [switch]$BypassSecurityGroupManagerCheck)
    Assert-DemoConnected; Wait-Demo 200 450
    $g = Find-DemoGroup $Identity
    $m = Find-DemoRecipient $Member
    if (-not $m) { Stop-Demo 'ManagementObjectNotFoundException' "Le destinataire « $Member » est introuvable." }
    if ($g.Members -contains $m.PrimarySmtpAddress) {
        Stop-Demo 'MemberAlreadyExistsException' "Le destinataire « $($m.PrimarySmtpAddress) » est déjà membre du groupe « $($g.Name) »."
    }
    [void]$g.Members.Add($m.PrimarySmtpAddress)
}
function Remove-DistributionGroupMember {
    [CmdletBinding(SupportsShouldProcess = $true)] param([string]$Identity, [string]$Member, [switch]$BypassSecurityGroupManagerCheck)
    Assert-DemoConnected; Wait-Demo 200 450
    $g = Find-DemoGroup $Identity
    $stored = $g.Members | Where-Object { $_ -eq $Member } | Select-Object -First 1
    if (-not $stored) { Stop-Demo 'MemberNotFoundException' "Le destinataire « $Member » n'est pas membre du groupe « $($g.Name) »." }
    $g.Members.Remove($stored)
}
function Get-Mailbox {
    [CmdletBinding()] param([string]$Identity, [string]$Anr, [string[]]$RecipientTypeDetails, $ResultSize)
    Assert-DemoConnected; Wait-Demo 300 800
    $items = @($DemoStore.Mailboxes)
    if ($RecipientTypeDetails) { $items = @($items | Where-Object { $RecipientTypeDetails -contains $_.RecipientTypeDetails }) }
    if ($Anr) { $items = @($items | Where-Object { $_.Name -like "*$Anr*" -or $_.PrimarySmtpAddress -like "*$Anr*" }) }
    if ($ResultSize -and "$ResultSize" -ne 'Unlimited') { $items = @($items | Select-Object -First ([int]$ResultSize)) }
    $items
}
function Get-Recipient {
    [CmdletBinding()] param([string]$Identity)
    Assert-DemoConnected; Wait-Demo
    $r = Find-DemoRecipient $Identity
    if (-not $r) { Stop-Demo 'ManagementObjectNotFoundException' "Le destinataire « $Identity » est introuvable." }
    $r
}

function Get-ServicePrincipal {
    [CmdletBinding()] param([string]$Identity)
    Assert-DemoConnected; Wait-Demo
    if ($Identity) { return (Find-DemoPrincipal $Identity) }
    @($DemoStore.ServicePrincipals)
}
function New-ServicePrincipal {
    [CmdletBinding()] param([string]$AppId, [string]$ObjectId, [string]$DisplayName)
    Assert-DemoConnected; Wait-Demo 400 800
    if (@($DemoStore.ServicePrincipals | Where-Object { $_.AppId -eq $AppId -or $_.ObjectId -eq $ObjectId }).Count) {
        Stop-Demo 'ADObjectAlreadyExistsException' "Un principal de service existe déjà pour l'application $AppId."
    }
    $sp = New-DemoServicePrincipal $AppId $ObjectId $DisplayName
    [void]$DemoStore.ServicePrincipals.Add($sp)
    $sp
}
function Remove-ServicePrincipal {
    [CmdletBinding(SupportsShouldProcess = $true)] param([string]$Identity)
    Assert-DemoConnected; Wait-Demo
    $sp = Find-DemoPrincipal $Identity
    $DemoStore.ServicePrincipals.Remove($sp)
    foreach ($a in @($DemoStore.Assignments | Where-Object { $_.RoleAssignee -eq $sp.ObjectId })) { $DemoStore.Assignments.Remove($a) }
}
function Get-ManagementScope {
    [CmdletBinding()] param([string]$Identity)
    Assert-DemoConnected; Wait-Demo
    $items = @($DemoStore.Scopes)
    if ($Identity) {
        $items = @($items | Where-Object { $_.Name -eq $Identity })
        if (-not $items.Count) { Stop-Demo 'ManagementObjectNotFoundException' "La portée de gestion « $Identity » est introuvable." }
    }
    $items
}
function New-ManagementScope {
    [CmdletBinding()] param([string]$Name, [string]$RecipientRestrictionFilter)
    Assert-DemoConnected; Wait-Demo
    if ($Name.Length -gt 64) { Stop-Demo 'ArgumentException' "Le nom « $Name » dépasse 64 caractères." }
    if (@($DemoStore.Scopes | Where-Object { $_.Name -eq $Name }).Count) { Stop-Demo 'ADObjectAlreadyExistsException' "La portée « $Name » existe déjà." }
    $s = [pscustomobject]@{ Name = $Name; RecipientFilter = $RecipientRestrictionFilter; Exclusive = $false; ScopeRestrictionType = 'RecipientScope' }
    [void]$DemoStore.Scopes.Add($s)
    $s
}
function Get-ManagementRoleAssignment {
    [CmdletBinding()] param([string]$Identity, [string]$RoleAssigneeType, [string]$Role)
    Assert-DemoConnected; Wait-Demo 300 700
    # Attributions d'administrateurs fictives : vérifient le filtrage sur RoleAssigneeType.
    $admins = @(
        [pscustomobject]@{ Name = 'Mail Recipients-Organization Management'; Role = 'Mail Recipients'; RoleAssignee = 'Organization Management'; RoleAssigneeName = 'Organization Management'; RoleAssigneeType = 'RoleGroup'; RecipientWriteScope = 'Organization' },
        [pscustomobject]@{ Name = 'MyBaseOptions-Default Role Assignment Policy'; Role = 'MyBaseOptions'; RoleAssignee = 'Default Role Assignment Policy'; RoleAssigneeName = 'Default Role Assignment Policy'; RoleAssigneeType = 'RoleAssignmentPolicy'; RecipientWriteScope = 'Self' }
    )
    $items = @($admins) + @($DemoStore.Assignments)
    if ($RoleAssigneeType) { $items = @($items | Where-Object { $_.RoleAssigneeType -eq $RoleAssigneeType }) }
    if ($Role) { $items = @($items | Where-Object { $_.Role -eq $Role }) }
    if ($Identity) { $items = @($items | Where-Object { $_.Name -eq $Identity }) }
    $items
}
function New-ManagementRoleAssignment {
    [CmdletBinding()] param([string]$Name, [string]$Role, [string]$App, [string]$CustomResourceScope, [string]$RecipientGroupScope, [string]$RecipientAdministrativeUnitScope)
    Assert-DemoConnected; Wait-Demo 500 900
    $sp = Find-DemoPrincipal $App
    if ($Role -notlike 'Application *') { Stop-Demo 'ArgumentException' "Le rôle « $Role » n'est pas un rôle d'application." }
    if ($CustomResourceScope -and -not @($DemoStore.Scopes | Where-Object { $_.Name -eq $CustomResourceScope }).Count) {
        Stop-Demo 'ManagementObjectNotFoundException' "La portée de gestion « $CustomResourceScope » est introuvable."
    }
    if (@($DemoStore.Assignments | Where-Object { $_.RoleAssignee -eq $sp.ObjectId -and $_.Role -eq $Role -and $_.CustomResourceScope -eq $CustomResourceScope }).Count) {
        Stop-Demo 'ADObjectAlreadyExistsException' "Le rôle « $Role » est déjà attribué à « $($sp.DisplayName) » sur cette portée."
    }
    $a = New-DemoAssignment $sp $Role $CustomResourceScope
    [void]$DemoStore.Assignments.Add($a)
    $a
}
function Remove-ManagementRoleAssignment {
    [CmdletBinding(SupportsShouldProcess = $true)] param([string]$Identity)
    Assert-DemoConnected; Wait-Demo
    $a = $DemoStore.Assignments | Where-Object { $_.Name -eq $Identity } | Select-Object -First 1
    if (-not $a) { Stop-Demo 'ManagementObjectNotFoundException' "L'attribution de rôle « $Identity » est introuvable." }
    $DemoStore.Assignments.Remove($a)
}
function Test-ServicePrincipalAuthorization {
    [CmdletBinding()] param([string]$Identity, [string]$Resource)
    Assert-DemoConnected; Wait-Demo 150 350
    $sp = Find-DemoPrincipal $Identity
    $mbx = $DemoStore.Mailboxes | Where-Object { $_.PrimarySmtpAddress -eq $Resource -or $_.Name -eq $Resource -or $_.Alias -eq $Resource } | Select-Object -First 1
    if ($Resource -and -not $mbx) { Stop-Demo 'ManagementObjectNotFoundException' "La boîte aux lettres « $Resource » est introuvable." }
    foreach ($a in @($DemoStore.Assignments | Where-Object { $_.RoleAssignee -eq $sp.ObjectId })) {
        $scope = $DemoStore.Scopes | Where-Object { $_.Name -eq $a.CustomResourceScope } | Select-Object -First 1
        $inScope = 'Not Run'
        if ($mbx) {
            $inScope = $false
            if ($scope -and $scope.RecipientFilter -match "MemberOfGroup -eq '(.+)'$") {
                $g = Find-DemoRecipient ($Matches[1] -replace "''", "'")
                $inScope = [bool]($g -and $g.Members -contains $mbx.PrimarySmtpAddress)
            }
        }
        [pscustomobject]@{
            RoleName = $a.Role; GrantedPermissions = ($a.Role -replace '^Application ', ''); AllowedResourceScope = $a.CustomResourceScope
            ScopeType = 'CustomRecipientScope'; InScope = $inScope
        }
    }
}
'@
#endregion

#region ---------- Interface (XAML) ----------
[xml]$Xaml = @'
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
        xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Title="Accès des applications aux boîtes aux lettres"
        Width="1360" Height="840" MinWidth="1060" MinHeight="660"
        WindowStartupLocation="CenterScreen" Background="#F4F6F8"
        FontFamily="Segoe UI" FontSize="13" Foreground="#1F2A37"
        UseLayoutRounding="True" TextOptions.TextFormattingMode="Display">
  <Window.Resources>
    <FontFamily x:Key="Mono">Cascadia Mono, Consolas, Courier New</FontFamily>
    <FontFamily x:Key="Icons">Segoe Fluent Icons, Segoe MDL2 Assets</FontFamily>

    <Style x:Key="FocusRing">
      <Setter Property="Control.Template">
        <Setter.Value>
          <ControlTemplate>
            <Rectangle Margin="-3" Stroke="#0E6B6B" StrokeThickness="2" RadiusX="5" RadiusY="5" SnapsToDevicePixels="True"/>
          </ControlTemplate>
        </Setter.Value>
      </Setter>
    </Style>

    <!-- Boutons : secondaire (Btn), principal, discret, destructif discret, destructif plein -->
    <Style x:Key="Btn" TargetType="Button">
      <Setter Property="FocusVisualStyle" Value="{StaticResource FocusRing}"/>
      <Setter Property="Height" Value="32"/>
      <Setter Property="MinWidth" Value="32"/>
      <Setter Property="Padding" Value="14,0"/>
      <Setter Property="Cursor" Value="Hand"/>
      <Setter Property="FontWeight" Value="SemiBold"/>
      <Setter Property="Background" Value="#FFFFFF"/>
      <Setter Property="Foreground" Value="#1F2A37"/>
      <Setter Property="BorderBrush" Value="#B8C0CA"/>
      <Setter Property="BorderThickness" Value="1"/>
      <Setter Property="Template">
        <Setter.Value>
          <ControlTemplate TargetType="Button">
            <Border x:Name="Bd" Background="{TemplateBinding Background}" BorderBrush="{TemplateBinding BorderBrush}"
                    BorderThickness="{TemplateBinding BorderThickness}" CornerRadius="4" Padding="{TemplateBinding Padding}" SnapsToDevicePixels="True">
              <ContentPresenter HorizontalAlignment="Center" VerticalAlignment="Center" RecognizesAccessKey="False"/>
            </Border>
            <ControlTemplate.Triggers>
              <Trigger Property="IsEnabled" Value="False">
                <Setter TargetName="Bd" Property="Opacity" Value="0.45"/>
              </Trigger>
            </ControlTemplate.Triggers>
          </ControlTemplate>
        </Setter.Value>
      </Setter>
      <Style.Triggers>
        <Trigger Property="IsMouseOver" Value="True"><Setter Property="Background" Value="#EEF1F4"/></Trigger>
        <Trigger Property="IsPressed" Value="True"><Setter Property="Background" Value="#E1E6EB"/></Trigger>
        <Trigger Property="IsEnabled" Value="False"><Setter Property="Cursor" Value="Arrow"/></Trigger>
      </Style.Triggers>
    </Style>
    <Style x:Key="PrimaryBtn" TargetType="Button" BasedOn="{StaticResource Btn}">
      <Setter Property="Background" Value="#0E6B6B"/>
      <Setter Property="BorderBrush" Value="#0E6B6B"/>
      <Setter Property="Foreground" Value="#FFFFFF"/>
      <Style.Triggers>
        <Trigger Property="IsMouseOver" Value="True"><Setter Property="Background" Value="#0B5858"/><Setter Property="BorderBrush" Value="#0B5858"/></Trigger>
        <Trigger Property="IsPressed" Value="True"><Setter Property="Background" Value="#094848"/></Trigger>
      </Style.Triggers>
    </Style>
    <Style x:Key="GhostBtn" TargetType="Button" BasedOn="{StaticResource Btn}">
      <Setter Property="Background" Value="Transparent"/>
      <Setter Property="BorderBrush" Value="Transparent"/>
      <Setter Property="Padding" Value="10,0"/>
    </Style>
    <Style x:Key="DangerGhostBtn" TargetType="Button" BasedOn="{StaticResource GhostBtn}">
      <Setter Property="Foreground" Value="#B42318"/>
      <Style.Triggers>
        <Trigger Property="IsMouseOver" Value="True"><Setter Property="Background" Value="#FDECEA"/></Trigger>
      </Style.Triggers>
    </Style>
    <Style x:Key="DangerBtn" TargetType="Button" BasedOn="{StaticResource Btn}">
      <Setter Property="Background" Value="#B42318"/>
      <Setter Property="BorderBrush" Value="#B42318"/>
      <Setter Property="Foreground" Value="#FFFFFF"/>
      <Style.Triggers>
        <Trigger Property="IsMouseOver" Value="True"><Setter Property="Background" Value="#962016"/><Setter Property="BorderBrush" Value="#962016"/></Trigger>
        <Trigger Property="IsPressed" Value="True"><Setter Property="Background" Value="#7E1B12"/></Trigger>
      </Style.Triggers>
    </Style>

    <!-- Champ texte : le texte d'aide (placeholder) vient de AutomationProperties.HelpText -->
    <Style x:Key="Field" TargetType="TextBox">
      <Setter Property="Height" Value="32"/>
      <Setter Property="Padding" Value="8,0"/>
      <Setter Property="VerticalContentAlignment" Value="Center"/>
      <Setter Property="Background" Value="#FFFFFF"/>
      <Setter Property="Foreground" Value="#1F2A37"/>
      <Setter Property="BorderBrush" Value="#B8C0CA"/>
      <Setter Property="BorderThickness" Value="1"/>
      <Setter Property="FocusVisualStyle" Value="{x:Null}"/>
      <Setter Property="Template">
        <Setter.Value>
          <ControlTemplate TargetType="TextBox">
            <Grid>
              <Border x:Name="Bd" Background="{TemplateBinding Background}" BorderBrush="{TemplateBinding BorderBrush}"
                      BorderThickness="{TemplateBinding BorderThickness}" CornerRadius="4" SnapsToDevicePixels="True">
                <Grid>
                  <TextBlock x:Name="Ph" Text="{Binding Path=(AutomationProperties.HelpText), RelativeSource={RelativeSource TemplatedParent}}"
                             Foreground="#8A95A3" Margin="{TemplateBinding Padding}" Padding="2,0,0,0" VerticalAlignment="Center"
                             Visibility="Collapsed" IsHitTestVisible="False"/>
                  <ScrollViewer x:Name="PART_ContentHost" VerticalAlignment="{TemplateBinding VerticalContentAlignment}"
                                Focusable="False" HorizontalScrollBarVisibility="Hidden" VerticalScrollBarVisibility="Hidden"/>
                </Grid>
              </Border>
              <Border x:Name="Ring" BorderBrush="#0E6B6B" BorderThickness="2" CornerRadius="4" Visibility="Collapsed" IsHitTestVisible="False"/>
            </Grid>
            <ControlTemplate.Triggers>
              <Trigger Property="Text" Value=""><Setter TargetName="Ph" Property="Visibility" Value="Visible"/></Trigger>
              <Trigger Property="IsMouseOver" Value="True"><Setter TargetName="Bd" Property="BorderBrush" Value="#8A95A3"/></Trigger>
              <Trigger Property="Tag" Value="error"><Setter TargetName="Bd" Property="BorderBrush" Value="#B42318"/></Trigger>
              <Trigger Property="IsKeyboardFocused" Value="True"><Setter TargetName="Ring" Property="Visibility" Value="Visible"/></Trigger>
              <Trigger Property="IsEnabled" Value="False"><Setter TargetName="Bd" Property="Opacity" Value="0.55"/></Trigger>
            </ControlTemplate.Triggers>
          </ControlTemplate>
        </Setter.Value>
      </Setter>
    </Style>

    <!-- Contrôle segmenté (2 à 3 options) -->
    <Style x:Key="Segment" TargetType="RadioButton">
      <Setter Property="FocusVisualStyle" Value="{StaticResource FocusRing}"/>
      <Setter Property="Cursor" Value="Hand"/>
      <Setter Property="Foreground" Value="#1F2A37"/>
      <Setter Property="Template">
        <Setter.Value>
          <ControlTemplate TargetType="RadioButton">
            <Border x:Name="Bd" Background="#FFFFFF" BorderBrush="#B8C0CA" BorderThickness="1" Height="30" Padding="12,0" Margin="0,0,-1,0">
              <ContentPresenter VerticalAlignment="Center" HorizontalAlignment="Center"/>
            </Border>
            <ControlTemplate.Triggers>
              <Trigger Property="IsMouseOver" Value="True"><Setter TargetName="Bd" Property="Background" Value="#EEF1F4"/></Trigger>
              <Trigger Property="IsChecked" Value="True">
                <Setter TargetName="Bd" Property="Background" Value="#E3F0EF"/>
                <Setter TargetName="Bd" Property="BorderBrush" Value="#0E6B6B"/>
                <Setter Property="Foreground" Value="#0E6B6B"/>
                <Setter Property="FontWeight" Value="SemiBold"/>
                <Setter Property="Panel.ZIndex" Value="1"/>
              </Trigger>
            </ControlTemplate.Triggers>
          </ControlTemplate>
        </Setter.Value>
      </Setter>
    </Style>

    <!-- Choix exclusif avec explication : Tag = titre, Content = description -->
    <Style x:Key="ChoiceRadio" TargetType="RadioButton">
      <Setter Property="FocusVisualStyle" Value="{StaticResource FocusRing}"/>
      <Setter Property="Cursor" Value="Hand"/>
      <Setter Property="Margin" Value="0,0,0,6"/>
      <Setter Property="Template">
        <Setter.Value>
          <ControlTemplate TargetType="RadioButton">
            <Border x:Name="Bd" Background="#FFFFFF" BorderBrush="#D9DEE4" BorderThickness="1" CornerRadius="4" Padding="10,8">
              <Grid>
                <Grid.ColumnDefinitions>
                  <ColumnDefinition Width="24"/>
                  <ColumnDefinition Width="*"/>
                </Grid.ColumnDefinitions>
                <Grid Width="14" Height="14" VerticalAlignment="Top" HorizontalAlignment="Left" Margin="0,2,0,0">
                  <Ellipse x:Name="Ring" Stroke="#8A95A3" StrokeThickness="1.5" Fill="#FFFFFF"/>
                  <Ellipse x:Name="Dot" Width="6" Height="6" Fill="#0E6B6B" Visibility="Collapsed"/>
                </Grid>
                <StackPanel Grid.Column="1">
                  <TextBlock Text="{Binding Tag, RelativeSource={RelativeSource TemplatedParent}}" FontWeight="SemiBold" TextWrapping="Wrap"/>
                  <ContentPresenter Margin="0,2,0,0" TextElement.Foreground="#5A6573">
                    <ContentPresenter.Resources>
                      <Style TargetType="TextBlock"><Setter Property="TextWrapping" Value="Wrap"/><Setter Property="FontSize" Value="12"/></Style>
                    </ContentPresenter.Resources>
                  </ContentPresenter>
                </StackPanel>
              </Grid>
            </Border>
            <ControlTemplate.Triggers>
              <Trigger Property="IsMouseOver" Value="True"><Setter TargetName="Bd" Property="BorderBrush" Value="#8A95A3"/></Trigger>
              <Trigger Property="IsChecked" Value="True">
                <Setter TargetName="Bd" Property="BorderBrush" Value="#0E6B6B"/>
                <Setter TargetName="Bd" Property="Background" Value="#F1F8F7"/>
                <Setter TargetName="Ring" Property="Stroke" Value="#0E6B6B"/>
                <Setter TargetName="Dot" Property="Visibility" Value="Visible"/>
              </Trigger>
              <Trigger Property="IsEnabled" Value="False"><Setter TargetName="Bd" Property="Opacity" Value="0.5"/></Trigger>
            </ControlTemplate.Triggers>
          </ControlTemplate>
        </Setter.Value>
      </Setter>
    </Style>

    <Style x:Key="PolicyItem" TargetType="ListBoxItem">
      <Setter Property="FocusVisualStyle" Value="{x:Null}"/>
      <Setter Property="Cursor" Value="Hand"/>
      <Setter Property="Template">
        <Setter.Value>
          <ControlTemplate TargetType="ListBoxItem">
            <Grid>
              <Border x:Name="Bd" Background="Transparent" BorderBrush="Transparent" BorderThickness="3,0,0,0" Padding="13,10,16,10">
                <ContentPresenter/>
              </Border>
              <Border x:Name="Kf" BorderBrush="#0E6B6B" BorderThickness="2" Visibility="Collapsed" IsHitTestVisible="False"/>
            </Grid>
            <ControlTemplate.Triggers>
              <Trigger Property="IsMouseOver" Value="True"><Setter TargetName="Bd" Property="Background" Value="#F4F6F8"/></Trigger>
              <Trigger Property="IsSelected" Value="True">
                <Setter TargetName="Bd" Property="Background" Value="#E3F0EF"/>
                <Setter TargetName="Bd" Property="BorderBrush" Value="#0E6B6B"/>
              </Trigger>
              <Trigger Property="IsKeyboardFocused" Value="True"><Setter TargetName="Kf" Property="Visibility" Value="Visible"/></Trigger>
            </ControlTemplate.Triggers>
          </ControlTemplate>
        </Setter.Value>
      </Setter>
    </Style>

    <Style x:Key="PickItem" TargetType="ListBoxItem">
      <Setter Property="FocusVisualStyle" Value="{x:Null}"/>
      <Setter Property="Cursor" Value="Hand"/>
      <Setter Property="Template">
        <Setter.Value>
          <ControlTemplate TargetType="ListBoxItem">
            <Grid>
              <Border x:Name="Bd" Background="Transparent" BorderBrush="#EDF0F3" BorderThickness="0,0,0,1" Padding="10,7">
                <ContentPresenter/>
              </Border>
              <Border x:Name="Kf" BorderBrush="#0E6B6B" BorderThickness="2" Visibility="Collapsed" IsHitTestVisible="False"/>
            </Grid>
            <ControlTemplate.Triggers>
              <Trigger Property="IsMouseOver" Value="True"><Setter TargetName="Bd" Property="Background" Value="#F4F6F8"/></Trigger>
              <Trigger Property="IsSelected" Value="True"><Setter TargetName="Bd" Property="Background" Value="#E3F0EF"/></Trigger>
              <Trigger Property="IsKeyboardFocused" Value="True"><Setter TargetName="Kf" Property="Visibility" Value="Visible"/></Trigger>
              <Trigger Property="IsEnabled" Value="False"><Setter TargetName="Bd" Property="Opacity" Value="0.6"/><Setter Property="Cursor" Value="Arrow"/></Trigger>
            </ControlTemplate.Triggers>
          </ControlTemplate>
        </Setter.Value>
      </Setter>
      <Style.Triggers>
        <DataTrigger Binding="{Binding IsMember}" Value="True"><Setter Property="IsEnabled" Value="False"/></DataTrigger>
      </Style.Triggers>
    </Style>

    <Style x:Key="GridHeader" TargetType="DataGridColumnHeader">
      <Setter Property="Background" Value="#FFFFFF"/>
      <Setter Property="Foreground" Value="#5A6573"/>
      <Setter Property="FontSize" Value="12"/>
      <Setter Property="FontWeight" Value="SemiBold"/>
      <Setter Property="Height" Value="34"/>
      <Setter Property="Padding" Value="10,0"/>
      <Setter Property="BorderBrush" Value="#D9DEE4"/>
      <Setter Property="BorderThickness" Value="0,0,0,1"/>
      <Setter Property="HorizontalContentAlignment" Value="Left"/>
      <Setter Property="VerticalContentAlignment" Value="Center"/>
      <Setter Property="Cursor" Value="Hand"/>
    </Style>
    <Style x:Key="GridCell" TargetType="DataGridCell">
      <Setter Property="BorderThickness" Value="0"/>
      <Setter Property="FocusVisualStyle" Value="{x:Null}"/>
      <Setter Property="Padding" Value="10,0"/>
      <Setter Property="Template">
        <Setter.Value>
          <ControlTemplate TargetType="DataGridCell">
            <Border Background="{TemplateBinding Background}" Padding="{TemplateBinding Padding}" SnapsToDevicePixels="True">
              <ContentPresenter VerticalAlignment="Center"/>
            </Border>
          </ControlTemplate>
        </Setter.Value>
      </Setter>
      <Style.Triggers>
        <Trigger Property="IsSelected" Value="True">
          <Setter Property="Background" Value="#E3F0EF"/>
          <Setter Property="Foreground" Value="#1F2A37"/>
        </Trigger>
      </Style.Triggers>
    </Style>
    <Style x:Key="GridRow" TargetType="DataGridRow">
      <Setter Property="Background" Value="#FFFFFF"/>
      <Style.Triggers>
        <Trigger Property="IsMouseOver" Value="True"><Setter Property="Background" Value="#F4F6F8"/></Trigger>
      </Style.Triggers>
    </Style>
  </Window.Resources>

  <Grid Background="#F4F6F8">
    <Grid.RowDefinitions>
      <RowDefinition Height="52"/>
      <RowDefinition Height="*"/>
      <RowDefinition Height="Auto"/>
      <RowDefinition Height="34"/>
    </Grid.RowDefinitions>

    <!-- En-tête -->
    <Border Grid.Row="0" Background="#FFFFFF" BorderBrush="#D9DEE4" BorderThickness="0,0,0,1">
      <DockPanel Margin="20,0,12,0">
        <StackPanel DockPanel.Dock="Right" Orientation="Horizontal" VerticalAlignment="Center" Margin="16,0,0,0">
          <Ellipse x:Name="ConnDot" Width="8" Height="8" Fill="#B8C0CA" VerticalAlignment="Center" Margin="0,0,8,0"/>
          <TextBlock x:Name="ConnText" Text="Non connecté" Foreground="#5A6573" VerticalAlignment="Center"/>
          <TextBlock x:Name="TenantText" FontFamily="{StaticResource Mono}" FontSize="12" Foreground="#5A6573" Margin="10,0,0,0" VerticalAlignment="Center"/>
          <Button x:Name="DisconnectBtn" Style="{StaticResource GhostBtn}" Content="Se déconnecter" FontWeight="Normal" Margin="10,0,0,0" Visibility="Collapsed"/>
        </StackPanel>
        <TextBlock DockPanel.Dock="Left" Text="Accès des applications aux boîtes aux lettres" FontSize="15" FontWeight="SemiBold" VerticalAlignment="Center"/>
        <Border x:Name="DemoBadge" DockPanel.Dock="Left" Visibility="Collapsed" Background="#FFF3D6" CornerRadius="3" Padding="6,2" Margin="12,0,0,0" VerticalAlignment="Center">
          <TextBlock Text="MODE DÉMO · données fictives" Foreground="#8A5300" FontSize="11" FontWeight="SemiBold"/>
        </Border>
        <TextBlock Text="Exchange Online · ACL et RBAC for Applications" Foreground="#5A6573" Margin="12,1,0,0" VerticalAlignment="Center" TextTrimming="CharacterEllipsis"/>
      </DockPanel>
    </Border>

    <!-- Vue : connexion -->
    <Grid x:Name="ConnectView" Grid.Row="1">
      <ScrollViewer VerticalScrollBarVisibility="Auto">
        <Border Width="480" VerticalAlignment="Center" HorizontalAlignment="Center" Margin="0,24" Background="#FFFFFF" BorderBrush="#D9DEE4" BorderThickness="1" CornerRadius="6" Padding="28,26">
          <StackPanel>
            <TextBlock Text="Connexion à Exchange Online" FontSize="22" FontWeight="SemiBold"/>
            <TextBlock Text="Utilisez un compte disposant du rôle Exchange Administrator (ou Organization Management)." Foreground="#5A6573" TextWrapping="Wrap" Margin="0,6,0,0"/>

            <Border x:Name="ModulePanel" Visibility="Collapsed" Margin="0,20,0,0" Background="#FFF3D6" CornerRadius="4" Padding="14,12">
              <StackPanel>
                <TextBlock Text="Le module ExchangeOnlineManagement n'est pas installé" FontWeight="SemiBold" Foreground="#8A5300" TextWrapping="Wrap"/>
                <TextBlock TextWrapping="Wrap" Margin="0,4,0,0" Text="Il est nécessaire pour se connecter. Il sera installé pour votre compte Windows uniquement, depuis PowerShell Gallery (1 à 2 minutes)."/>
                <TextBlock x:Name="ModuleError" Visibility="Collapsed" TextWrapping="Wrap" Margin="0,8,0,0" Foreground="#B42318"/>
                <Button x:Name="InstallBtn" Style="{StaticResource PrimaryBtn}" Content="Installer le module" HorizontalAlignment="Left" Margin="0,12,0,0"/>
              </StackPanel>
            </Border>

            <StackPanel x:Name="ConnectForm" Margin="0,22,0,0">
              <TextBlock Text="Compte administrateur (facultatif)" FontWeight="SemiBold"/>
              <TextBox x:Name="UpnBox" Style="{StaticResource Field}" Margin="0,6,0,0" AutomationProperties.HelpText="admin@votre-tenant.onmicrosoft.com"/>
              <TextBlock x:Name="UpnError" Visibility="Collapsed" Foreground="#B42318" FontSize="12" Margin="0,4,0,0" TextWrapping="Wrap"/>
              <TextBlock Text="Préremplit l'identifiant dans la fenêtre de connexion Microsoft." Foreground="#5A6573" FontSize="12" Margin="0,4,0,0" TextWrapping="Wrap"/>

              <TextBlock Text="Méthode de connexion" FontWeight="SemiBold" Margin="0,18,0,6"/>
              <RadioButton x:Name="AuthDefault" GroupName="Auth" IsChecked="True" Style="{StaticResource ChoiceRadio}"
                           Tag="Fenêtre de connexion Windows (recommandé)" Content="Comportement par défaut de Connect-ExchangeOnline."/>
              <RadioButton x:Name="AuthBrowser" GroupName="Auth" Style="{StaticResource ChoiceRadio}"
                           Tag="Navigateur web" Content="Si la fenêtre Windows ne s'ouvre pas ou échoue (-DisableWAM)."/>
              <RadioButton x:Name="AuthDevice" GroupName="Auth" Style="{StaticResource ChoiceRadio}" Visibility="Collapsed"
                           Tag="Code d'appareil" Content="Connexion depuis un autre appareil ; le code s'affiche dans le journal (-Device)."/>

              <Border x:Name="ConnectError" Visibility="Collapsed" Background="#FDECEA" CornerRadius="4" Padding="12,10" Margin="0,14,0,0">
                <TextBlock x:Name="ConnectErrorText" TextWrapping="Wrap" Foreground="#B42318"/>
              </Border>
              <TextBlock x:Name="ConnectHint" Visibility="Collapsed" TextWrapping="Wrap" Foreground="#5A6573" Margin="0,14,0,0"/>
              <Button x:Name="ConnectBtn" Style="{StaticResource PrimaryBtn}" Content="Se connecter" HorizontalAlignment="Right" MinWidth="160" Height="36" Margin="0,18,0,0"/>
            </StackPanel>
            <TextBlock x:Name="EnvText" FontSize="11" Foreground="#5A6573" Margin="0,18,0,0" TextWrapping="Wrap"/>
          </StackPanel>
        </Border>
      </ScrollViewer>
    </Grid>

    <!-- Vue : principale -->
    <Grid x:Name="MainView" Grid.Row="1" Visibility="Collapsed">
      <Grid.ColumnDefinitions>
        <ColumnDefinition Width="320"/>
        <ColumnDefinition Width="*"/>
      </Grid.ColumnDefinitions>

      <!-- Liste des politiques -->
      <Border Grid.Column="0" Background="#FFFFFF" BorderBrush="#D9DEE4" BorderThickness="0,0,1,0">
        <DockPanel>
          <StackPanel DockPanel.Dock="Top" Margin="16,18,12,10">
            <Grid>
              <StackPanel Orientation="Horizontal" VerticalAlignment="Center">
                <TextBlock Text="Applications" FontSize="15" FontWeight="SemiBold"/>
                <TextBlock x:Name="PolicyCount" Foreground="#5A6573" Margin="8,0,0,1" VerticalAlignment="Bottom"/>
              </StackPanel>
              <Button x:Name="RefreshBtn" Style="{StaticResource GhostBtn}" HorizontalAlignment="Right" Height="28" Padding="8,0" ToolTip="Recharger les politiques ACL et les rôles RBAC (F5)">
                <StackPanel Orientation="Horizontal">
                  <TextBlock Text="&#xE72C;" FontFamily="{StaticResource Icons}" FontSize="12" VerticalAlignment="Center"/>
                  <TextBlock Text="Actualiser" Margin="6,0,0,0" FontWeight="Normal"/>
                </StackPanel>
              </Button>
            </Grid>
            <TextBlock Text="Une ligne par configuration : politique ACL ou rôles RBAC d'une application Entra." Foreground="#5A6573" FontSize="12" TextWrapping="Wrap" Margin="0,4,4,0"/>
            <Button x:Name="NewPolicyBtn" Style="{StaticResource Btn}" Content="Nouvelle configuration…" HorizontalAlignment="Stretch" Margin="0,12,4,0"/>
          </StackPanel>
          <Border x:Name="RbacNotice" DockPanel.Dock="Top" Visibility="Collapsed" Background="#FFF3D6" CornerRadius="4" Padding="10,8" Margin="16,0,12,8">
            <TextBlock x:Name="RbacNoticeText" TextWrapping="Wrap" FontSize="12" Foreground="#5C3A00"/>
          </Border>
          <Grid>
            <ListBox x:Name="PolicyList" BorderThickness="0" Background="Transparent" Padding="0,2"
                     ScrollViewer.HorizontalScrollBarVisibility="Disabled" ItemContainerStyle="{StaticResource PolicyItem}">
              <ListBox.ItemTemplate>
                <DataTemplate>
                  <StackPanel>
                    <TextBlock Text="{Binding Title}" FontWeight="SemiBold" TextTrimming="CharacterEllipsis"/>
                    <TextBlock Text="{Binding AppId}" FontFamily="{StaticResource Mono}" FontSize="11" Foreground="#5A6573" Margin="0,2,0,0"/>
                    <StackPanel Orientation="Horizontal" Margin="0,6,0,0">
                      <Border CornerRadius="3" Padding="4,0" BorderThickness="1" BorderBrush="{Binding KindFg}" Margin="0,0,6,0" VerticalAlignment="Center">
                        <TextBlock Text="{Binding Kind}" FontSize="10" FontWeight="SemiBold" Foreground="{Binding KindFg}"/>
                      </Border>
                      <Border CornerRadius="3" Padding="5,1" Background="{Binding BadgeBg}">
                        <TextBlock Text="{Binding AccessLabel}" FontSize="11" FontWeight="SemiBold" Foreground="{Binding BadgeFg}"/>
                      </Border>
                      <TextBlock Text="{Binding ScopeName}" FontSize="11" Foreground="#5A6573" Margin="6,0,0,0" VerticalAlignment="Center" TextTrimming="CharacterEllipsis" MaxWidth="130"/>
                    </StackPanel>
                    <TextBlock Text="{Binding WarnText}" FontSize="11" Foreground="#B42318" Margin="0,4,0,0">
                      <TextBlock.Style>
                        <Style TargetType="TextBlock">
                          <Style.Triggers>
                            <DataTrigger Binding="{Binding WarnText}" Value=""><Setter Property="Visibility" Value="Collapsed"/></DataTrigger>
                          </Style.Triggers>
                        </Style>
                      </TextBlock.Style>
                    </TextBlock>
                  </StackPanel>
                </DataTemplate>
              </ListBox.ItemTemplate>
            </ListBox>
            <StackPanel x:Name="PolicySkeleton" Visibility="Collapsed" Margin="16,8,16,0">
              <StackPanel Margin="0,4,0,18">
                <Border Height="12" Width="180" Background="#E6EAEE" CornerRadius="3" HorizontalAlignment="Left"/>
                <Border Height="9" Width="250" Background="#E6EAEE" CornerRadius="3" HorizontalAlignment="Left" Margin="0,8,0,0"/>
                <Border Height="15" Width="130" Background="#E6EAEE" CornerRadius="3" HorizontalAlignment="Left" Margin="0,8,0,0"/>
              </StackPanel>
              <StackPanel Margin="0,4,0,18">
                <Border Height="12" Width="150" Background="#E6EAEE" CornerRadius="3" HorizontalAlignment="Left"/>
                <Border Height="9" Width="250" Background="#E6EAEE" CornerRadius="3" HorizontalAlignment="Left" Margin="0,8,0,0"/>
                <Border Height="15" Width="110" Background="#E6EAEE" CornerRadius="3" HorizontalAlignment="Left" Margin="0,8,0,0"/>
              </StackPanel>
              <StackPanel Margin="0,4,0,18">
                <Border Height="12" Width="200" Background="#E6EAEE" CornerRadius="3" HorizontalAlignment="Left"/>
                <Border Height="9" Width="250" Background="#E6EAEE" CornerRadius="3" HorizontalAlignment="Left" Margin="0,8,0,0"/>
                <Border Height="15" Width="140" Background="#E6EAEE" CornerRadius="3" HorizontalAlignment="Left" Margin="0,8,0,0"/>
              </StackPanel>
            </StackPanel>
            <StackPanel x:Name="PolicyEmpty" Visibility="Collapsed" Margin="16,12,16,0">
              <TextBlock Text="Aucune application encadrée dans ce tenant" FontWeight="SemiBold" TextWrapping="Wrap"/>
              <TextBlock TextWrapping="Wrap" Foreground="#5A6573" Margin="0,4,0,0" Text="Sans politique ACL ni rôle RBAC, une application disposant de permissions Mail.* « Application » dans Entra peut accéder à toutes les boîtes aux lettres du tenant."/>
              <Button x:Name="EmptyCreateBtn" Style="{StaticResource PrimaryBtn}" Content="Nouvelle configuration" HorizontalAlignment="Left" Margin="0,12,0,0"/>
            </StackPanel>
            <StackPanel x:Name="PolicyError" Visibility="Collapsed" Margin="16,12,16,0">
              <TextBlock Text="Impossible de charger les applications" FontWeight="SemiBold" Foreground="#B42318" TextWrapping="Wrap"/>
              <TextBlock x:Name="PolicyErrorText" TextWrapping="Wrap" Margin="0,4,0,0"/>
              <Button x:Name="PolicyRetryBtn" Style="{StaticResource Btn}" Content="Réessayer" HorizontalAlignment="Left" Margin="0,12,0,0"/>
            </StackPanel>
          </Grid>
        </DockPanel>
      </Border>

      <!-- Panneau de droite -->
      <Grid Grid.Column="1">
        <StackPanel x:Name="NoSelection" VerticalAlignment="Center" HorizontalAlignment="Center" MaxWidth="440">
          <TextBlock x:Name="NoSelTitle" FontSize="15" FontWeight="SemiBold" HorizontalAlignment="Center" TextAlignment="Center" TextWrapping="Wrap"/>
          <TextBlock x:Name="NoSelText" TextWrapping="Wrap" TextAlignment="Center" Foreground="#5A6573" Margin="0,6,0,0"/>
        </StackPanel>

        <!-- Détail d'une politique -->
        <!-- La hauteur suit la fenêtre (la liste des boîtes remplit l'espace) sans descendre sous MinHeight : au-delà, le panneau défile. -->
        <ScrollViewer x:Name="DetailView" Visibility="Collapsed" VerticalScrollBarVisibility="Auto" HorizontalScrollBarVisibility="Disabled">
        <Border x:Name="DetailBody" MinHeight="560">
        <DockPanel Margin="28,22,28,18">
          <Grid DockPanel.Dock="Top">
            <Grid.ColumnDefinitions>
              <ColumnDefinition Width="*"/>
              <ColumnDefinition Width="Auto"/>
            </Grid.ColumnDefinitions>
            <StackPanel>
              <TextBlock x:Name="DetailTitle" FontSize="22" FontWeight="SemiBold" TextTrimming="CharacterEllipsis"/>
              <DockPanel Margin="0,8,0,0">
                <Border x:Name="AccessBadge" CornerRadius="3" Padding="6,2" VerticalAlignment="Center">
                  <TextBlock x:Name="AccessBadgeText" FontSize="11" FontWeight="SemiBold"/>
                </Border>
                <TextBlock x:Name="AccessSentence" Margin="10,0,0,0" VerticalAlignment="Center" TextWrapping="Wrap"/>
              </DockPanel>
              <Grid Margin="0,12,0,0">
                <Grid.ColumnDefinitions>
                  <ColumnDefinition Width="130"/>
                  <ColumnDefinition Width="*"/>
                </Grid.ColumnDefinitions>
                <Grid.RowDefinitions>
                  <RowDefinition Height="Auto"/>
                  <RowDefinition Height="Auto"/>
                  <RowDefinition Height="Auto"/>
                </Grid.RowDefinitions>
                <TextBlock Text="ID d'application" Foreground="#5A6573" VerticalAlignment="Center" Height="28" Padding="0,6,0,0"/>
                <StackPanel Grid.Column="1" Orientation="Horizontal" Height="28">
                  <TextBlock x:Name="DetailAppId" FontFamily="{StaticResource Mono}" FontSize="12" VerticalAlignment="Center"/>
                  <Button x:Name="CopyAppIdBtn" Style="{StaticResource GhostBtn}" Content="Copier" Height="26" Padding="8,0" Margin="6,0,0,0" FontWeight="Normal"/>
                </StackPanel>
                <TextBlock Grid.Row="1" x:Name="DetailObjectIdLabel" Text="ID d'objet" Foreground="#5A6573" Height="26" Padding="0,5,0,0" TextTrimming="CharacterEllipsis"
                           ToolTip="ID d'objet du principal de service, page Entra › Applications d'entreprise"/>
                <TextBlock Grid.Row="1" Grid.Column="1" x:Name="DetailObjectId" FontFamily="{StaticResource Mono}" FontSize="12" Height="26" Padding="0,6,0,0"/>
                <TextBlock Grid.Row="2" x:Name="DetailGroupLabel" Text="Groupe de portée" Foreground="#5A6573" Height="26" Padding="0,5,0,0"/>
                <TextBlock Grid.Row="2" Grid.Column="1" x:Name="DetailGroup" FontFamily="{StaticResource Mono}" FontSize="12" Height="26" Padding="0,6,0,0" TextTrimming="CharacterEllipsis"/>
              </Grid>
            </StackPanel>
            <StackPanel Grid.Column="1" Margin="16,0,0,0">
              <Button x:Name="MigrateBtn" Style="{StaticResource GhostBtn}" Content="Passer en RBAC…" FontWeight="Normal" HorizontalAlignment="Right"
                      ToolTip="Créer la configuration RBAC équivalente (même application, même groupe)"/>
              <Button x:Name="DeletePolicyBtn" Style="{StaticResource DangerGhostBtn}" Content="Supprimer la politique…" FontWeight="Normal" HorizontalAlignment="Right" Margin="0,4,0,0"/>
            </StackPanel>
          </Grid>

          <Border x:Name="DetailNoteBox" DockPanel.Dock="Top" Visibility="Collapsed" Background="#FFF3D6" CornerRadius="4" Padding="12,9" Margin="0,12,0,0">
            <DockPanel>
              <Button x:Name="EntraCheckBtn" DockPanel.Dock="Right" Style="{StaticResource Btn}" Visibility="Collapsed" Margin="14,0,0,0" VerticalAlignment="Top"
                      Content="Vérifier dans Entra ID"/>
              <TextBlock x:Name="DetailNoteText" TextWrapping="Wrap" Foreground="#3D2A00" VerticalAlignment="Center"/>
            </DockPanel>
          </Border>

          <TextBlock x:Name="DelayNote" DockPanel.Dock="Top" TextWrapping="Wrap" Foreground="#5A6573" FontSize="12" Margin="0,10,0,0"/>

          <!-- Rôles RBAC de l'application -->
          <StackPanel x:Name="RbacPanel" DockPanel.Dock="Top" Visibility="Collapsed" Margin="0,20,0,0">
            <StackPanel Orientation="Horizontal">
              <TextBlock Text="Rôles Exchange attribués" FontSize="15" FontWeight="SemiBold"/>
              <TextBlock x:Name="RbacRoleCount" Foreground="#5A6573" Margin="8,0,0,1" VerticalAlignment="Bottom"/>
            </StackPanel>
            <Border BorderBrush="#D9DEE4" BorderThickness="1" CornerRadius="4" Background="#FFFFFF" Margin="0,8,0,0">
              <StackPanel>
                <ItemsControl x:Name="RbacRoles">
                  <ItemsControl.ItemTemplate>
                    <DataTemplate>
                      <Border BorderBrush="#EDF0F3" BorderThickness="0,0,0,1" Padding="12,6,6,6">
                        <Grid>
                          <Grid.ColumnDefinitions>
                            <ColumnDefinition Width="210"/>
                            <ColumnDefinition Width="*"/>
                            <ColumnDefinition Width="Auto"/>
                          </Grid.ColumnDefinitions>
                          <TextBlock Text="{Binding ShortRole}" FontWeight="SemiBold" VerticalAlignment="Center" ToolTip="{Binding Role}" TextTrimming="CharacterEllipsis"/>
                          <TextBlock Grid.Column="1" Text="{Binding ScopeText}" Foreground="{Binding ScopeFg}" VerticalAlignment="Center" TextTrimming="CharacterEllipsis" ToolTip="{Binding ScopeTip}"/>
                          <Button Grid.Column="2" Style="{StaticResource DangerGhostBtn}" Content="Retirer…" Height="26" FontWeight="Normal" Tag="{Binding}"
                                  ToolTip="Retirer ce rôle à l'application"/>
                        </Grid>
                      </Border>
                    </DataTemplate>
                  </ItemsControl.ItemTemplate>
                </ItemsControl>
                <TextBlock x:Name="RbacRolesEmpty" Visibility="Collapsed" TextWrapping="Wrap" Margin="12,10" Foreground="#5A6573"
                           Text="Aucun rôle : l'application est enregistrée dans Exchange mais RBAC ne lui donne accès à aucune boîte."/>
                <DockPanel x:Name="RbacAddRow" Margin="12,8,12,10">
                  <TextBlock Text="Ajouter un rôle" FontWeight="SemiBold" VerticalAlignment="Center" Margin="0,0,10,0"/>
                  <ComboBox x:Name="RbacRoleCombo" Width="330" Height="30" VerticalContentAlignment="Center" Padding="8,0"
                            DisplayMemberPath="Label" AutomationProperties.Name="Rôle à ajouter"/>
                  <Button x:Name="RbacAddRoleBtn" Style="{StaticResource Btn}" Content="Ajouter" Height="30" Margin="8,0,0,0" ToolTipService.ShowOnDisabled="True"/>
                  <TextBlock x:Name="RbacAddRoleNote" Foreground="#5A6573" FontSize="12" VerticalAlignment="Center" Margin="10,0,0,0" TextTrimming="CharacterEllipsis"/>
                </DockPanel>
              </StackPanel>
            </Border>
          </StackPanel>

          <StackPanel DockPanel.Dock="Top" Margin="0,22,0,10">
            <StackPanel Orientation="Horizontal">
              <TextBlock x:Name="MembersHeading" FontSize="15" FontWeight="SemiBold"/>
              <TextBlock x:Name="MemberCount" Foreground="#5A6573" Margin="8,0,0,1" VerticalAlignment="Bottom"/>
              <TextBlock x:Name="RbacScopeLabel" Visibility="Collapsed" Text="Portée :" Foreground="#5A6573" Margin="20,0,6,0" VerticalAlignment="Center"/>
              <ComboBox x:Name="RbacScopePicker" Visibility="Collapsed" Width="280" Height="28" VerticalContentAlignment="Center" Padding="8,0"
                        DisplayMemberPath="Label" AutomationProperties.Name="Portée affichée"/>
            </StackPanel>
            <Grid Margin="0,10,0,0">
              <Grid.ColumnDefinitions>
                <ColumnDefinition Width="*"/>
                <ColumnDefinition Width="Auto"/>
              </Grid.ColumnDefinitions>
              <Grid Width="260" HorizontalAlignment="Left">
                <TextBox x:Name="MemberFilter" Style="{StaticResource Field}" Padding="28,0,8,0"
                         AutomationProperties.Name="Filtrer les boîtes" AutomationProperties.HelpText="Filtrer par nom ou adresse"/>
                <TextBlock Text="&#xE721;" FontFamily="{StaticResource Icons}" FontSize="12" Foreground="#5A6573" Margin="10,0,0,0" VerticalAlignment="Center" IsHitTestVisible="False"/>
              </Grid>
              <StackPanel Grid.Column="1" Orientation="Horizontal">
                <Button x:Name="RemoveBtn" Style="{StaticResource DangerGhostBtn}" Content="Retirer" ToolTipService.ShowOnDisabled="True"/>
                <Button x:Name="TestBtn" Style="{StaticResource Btn}" Content="Tester l'accès" Margin="8,0,0,0" ToolTipService.ShowOnDisabled="True"/>
                <Button x:Name="AddBtn" Style="{StaticResource PrimaryBtn}" Content="Ajouter des boîtes…" Margin="8,0,0,0"/>
              </StackPanel>
            </Grid>
          </StackPanel>

          <StackPanel DockPanel.Dock="Bottom" Margin="0,14,0,0">
            <TextBlock Text="Tester une autre boîte" FontWeight="SemiBold"/>
            <StackPanel Orientation="Horizontal" Margin="0,6,0,0">
              <TextBox x:Name="AdhocBox" Style="{StaticResource Field}" Width="320"
                       AutomationProperties.Name="Adresse à tester" AutomationProperties.HelpText="adresse@domaine.com"/>
              <Button x:Name="AdhocBtn" Style="{StaticResource Btn}" Content="Tester" Margin="8,0,0,0"/>
              <Border x:Name="AdhocPill" Visibility="Collapsed" CornerRadius="3" Padding="8,3" Margin="12,0,0,0" VerticalAlignment="Center">
                <TextBlock x:Name="AdhocPillText" FontWeight="SemiBold" FontSize="12"/>
              </Border>
              <TextBlock x:Name="AdhocNote" Margin="10,0,0,0" VerticalAlignment="Center" Foreground="#5A6573" TextWrapping="Wrap" MaxWidth="420"/>
            </StackPanel>
          </StackPanel>

          <Grid>
            <Grid.ColumnDefinitions>
              <ColumnDefinition Width="*"/>
              <ColumnDefinition Width="Auto"/>
            </Grid.ColumnDefinitions>
            <Border BorderBrush="#D9DEE4" BorderThickness="1" CornerRadius="4" Background="#FFFFFF">
              <Grid>
                <DataGrid x:Name="MembersGrid" AutoGenerateColumns="False" IsReadOnly="True" HeadersVisibility="Column"
                          GridLinesVisibility="Horizontal" HorizontalGridLinesBrush="#EDF0F3" BorderThickness="0" Background="#FFFFFF"
                          RowHeight="36" SelectionMode="Extended" SelectionUnit="FullRow"
                          CanUserAddRows="False" CanUserDeleteRows="False" CanUserResizeRows="False" CanUserReorderColumns="False"
                          ColumnHeaderStyle="{StaticResource GridHeader}" CellStyle="{StaticResource GridCell}" RowStyle="{StaticResource GridRow}"
                          VerticalScrollBarVisibility="Auto" HorizontalScrollBarVisibility="Disabled">
                  <DataGrid.Columns>
                    <DataGridTemplateColumn Header="Nom" Width="1.2*" SortMemberPath="Name">
                      <DataGridTemplateColumn.CellTemplate>
                        <DataTemplate><TextBlock Text="{Binding Name}" FontWeight="SemiBold" TextTrimming="CharacterEllipsis"/></DataTemplate>
                      </DataGridTemplateColumn.CellTemplate>
                    </DataGridTemplateColumn>
                    <DataGridTemplateColumn Header="Adresse" Width="1.6*" SortMemberPath="PrimarySmtpAddress">
                      <DataGridTemplateColumn.CellTemplate>
                        <DataTemplate><TextBlock Text="{Binding PrimarySmtpAddress}" FontFamily="{StaticResource Mono}" FontSize="12" TextTrimming="CharacterEllipsis"/></DataTemplate>
                      </DataGridTemplateColumn.CellTemplate>
                    </DataGridTemplateColumn>
                    <DataGridTemplateColumn Header="Type" Width="110" SortMemberPath="TypeLabel">
                      <DataGridTemplateColumn.CellTemplate>
                        <DataTemplate><TextBlock Text="{Binding TypeLabel}" Foreground="#5A6573"/></DataTemplate>
                      </DataGridTemplateColumn.CellTemplate>
                    </DataGridTemplateColumn>
                    <DataGridTemplateColumn Header="Test d'accès" Width="120" SortMemberPath="AccessLabel">
                      <DataGridTemplateColumn.CellTemplate>
                        <DataTemplate>
                          <Border x:Name="Pill" CornerRadius="3" Padding="6,1" HorizontalAlignment="Left" Background="Transparent" ToolTip="{Binding AccessTip}">
                            <TextBlock x:Name="PillText" Text="{Binding AccessLabel}" FontSize="12" FontWeight="SemiBold" Foreground="#5A6573"/>
                          </Border>
                          <DataTemplate.Triggers>
                            <DataTrigger Binding="{Binding AccessState}" Value="Granted">
                              <Setter TargetName="Pill" Property="Background" Value="#E7F4EC"/>
                              <Setter TargetName="PillText" Property="Foreground" Value="#1C7A3A"/>
                            </DataTrigger>
                            <DataTrigger Binding="{Binding AccessState}" Value="Denied">
                              <Setter TargetName="Pill" Property="Background" Value="#FDECEA"/>
                              <Setter TargetName="PillText" Property="Foreground" Value="#B42318"/>
                            </DataTrigger>
                            <DataTrigger Binding="{Binding AccessState}" Value="Error">
                              <Setter TargetName="Pill" Property="Background" Value="#FDECEA"/>
                              <Setter TargetName="PillText" Property="Foreground" Value="#B42318"/>
                            </DataTrigger>
                            <DataTrigger Binding="{Binding AccessState}" Value="Unknown">
                              <Setter TargetName="Pill" Property="Background" Value="#FFF3D6"/>
                              <Setter TargetName="PillText" Property="Foreground" Value="#8A5300"/>
                            </DataTrigger>
                            <DataTrigger Binding="{Binding AccessState}" Value="Partial">
                              <Setter TargetName="Pill" Property="Background" Value="#FFF3D6"/>
                              <Setter TargetName="PillText" Property="Foreground" Value="#8A5300"/>
                            </DataTrigger>
                            <DataTrigger Binding="{Binding AccessState}" Value="Pending">
                              <Setter TargetName="Pill" Property="Background" Value="#E6EAEE"/>
                              <Setter TargetName="PillText" Property="Foreground" Value="#1F2A37"/>
                            </DataTrigger>
                          </DataTemplate.Triggers>
                        </DataTemplate>
                      </DataGridTemplateColumn.CellTemplate>
                    </DataGridTemplateColumn>
                  </DataGrid.Columns>
                </DataGrid>

                <StackPanel x:Name="MembersSkeleton" Visibility="Collapsed" Margin="12,48,12,0">
                  <Border Height="12" Background="#E6EAEE" CornerRadius="3" Margin="0,0,180,24"/>
                  <Border Height="12" Background="#E6EAEE" CornerRadius="3" Margin="0,0,120,24"/>
                  <Border Height="12" Background="#E6EAEE" CornerRadius="3" Margin="0,0,220,24"/>
                  <Border Height="12" Background="#E6EAEE" CornerRadius="3" Margin="0,0,160,24"/>
                </StackPanel>
                <StackPanel x:Name="MembersEmpty" Visibility="Collapsed" VerticalAlignment="Center" HorizontalAlignment="Center" MaxWidth="440" Margin="20">
                  <TextBlock x:Name="MembersEmptyTitle" FontSize="15" FontWeight="SemiBold" TextAlignment="Center" TextWrapping="Wrap"/>
                  <TextBlock x:Name="MembersEmptyText" Foreground="#5A6573" TextAlignment="Center" TextWrapping="Wrap" Margin="0,6,0,0"/>
                  <Button x:Name="MembersEmptyBtn" Style="{StaticResource Btn}" HorizontalAlignment="Center" Margin="0,14,0,0"/>
                </StackPanel>
                <StackPanel x:Name="MembersError" Visibility="Collapsed" VerticalAlignment="Center" HorizontalAlignment="Center" MaxWidth="480" Margin="20">
                  <TextBlock Text="Impossible de charger les boîtes du groupe" FontWeight="SemiBold" Foreground="#B42318" TextAlignment="Center" TextWrapping="Wrap"/>
                  <TextBlock x:Name="MembersErrorText" TextWrapping="Wrap" TextAlignment="Center" Margin="0,6,0,0"/>
                  <Button x:Name="MembersRetryBtn" Style="{StaticResource Btn}" Content="Réessayer" HorizontalAlignment="Center" Margin="0,14,0,0"/>
                </StackPanel>
              </Grid>
            </Border>

            <!-- Panneau d'ajout, à côté de la liste pour garder le contexte visible -->
            <Border x:Name="AddPanel" Grid.Column="1" Visibility="Collapsed" Width="370" Margin="16,0,0,0" Background="#FFFFFF" BorderBrush="#D9DEE4" BorderThickness="1" CornerRadius="4">
              <DockPanel Margin="16,12,16,16">
                <Grid DockPanel.Dock="Top">
                  <TextBlock Text="Ajouter des boîtes" FontSize="15" FontWeight="SemiBold" VerticalAlignment="Center"/>
                  <Button x:Name="AddCloseBtn" Style="{StaticResource GhostBtn}" Content="Fermer" HorizontalAlignment="Right" Height="28" FontWeight="Normal"/>
                </Grid>
                <TextBlock x:Name="AddSubtitle" DockPanel.Dock="Top" TextWrapping="Wrap" Foreground="#5A6573" FontSize="12" Margin="0,2,0,0"/>
                <StackPanel DockPanel.Dock="Top" Orientation="Horizontal" Margin="0,12,0,0">
                  <RadioButton x:Name="KindShared" GroupName="Kind" Style="{StaticResource Segment}" Content="Partagées" IsChecked="True"/>
                  <RadioButton x:Name="KindUser" GroupName="Kind" Style="{StaticResource Segment}" Content="Utilisateurs"/>
                  <RadioButton x:Name="KindAll" GroupName="Kind" Style="{StaticResource Segment}" Content="Toutes"/>
                </StackPanel>
                <Grid DockPanel.Dock="Top" Margin="0,8,0,0">
                  <Grid.ColumnDefinitions>
                    <ColumnDefinition Width="*"/>
                    <ColumnDefinition Width="Auto"/>
                  </Grid.ColumnDefinitions>
                  <TextBox x:Name="AddSearchBox" Style="{StaticResource Field}"
                           AutomationProperties.Name="Rechercher une boîte" AutomationProperties.HelpText="Nom ou adresse (vide = toutes)"/>
                  <Button x:Name="AddSearchBtn" Grid.Column="1" Style="{StaticResource Btn}" Content="Rechercher" Margin="8,0,0,0"/>
                </Grid>
                <DockPanel DockPanel.Dock="Bottom" Margin="0,12,0,0">
                  <Button x:Name="AddConfirmBtn" DockPanel.Dock="Right" Style="{StaticResource PrimaryBtn}" Content="Ajouter" MinWidth="130" ToolTipService.ShowOnDisabled="True"/>
                  <TextBlock x:Name="AddSelText" Foreground="#5A6573" VerticalAlignment="Center" TextWrapping="Wrap" Margin="0,0,8,0"/>
                </DockPanel>
                <TextBlock x:Name="AddNote" DockPanel.Dock="Bottom" Visibility="Collapsed" Foreground="#5A6573" FontSize="12" TextWrapping="Wrap" Margin="0,6,0,0"/>
                <Grid Margin="0,10,0,0">
                  <ListBox x:Name="AddResults" SelectionMode="Multiple" BorderBrush="#D9DEE4" BorderThickness="1"
                           ScrollViewer.HorizontalScrollBarVisibility="Disabled" ItemContainerStyle="{StaticResource PickItem}">
                    <ListBox.ItemTemplate>
                      <DataTemplate>
                        <Grid>
                          <Grid.ColumnDefinitions>
                            <ColumnDefinition Width="24"/>
                            <ColumnDefinition Width="*"/>
                          </Grid.ColumnDefinitions>
                          <CheckBox IsHitTestVisible="False" Focusable="False" VerticalAlignment="Top" Margin="0,2,0,0"
                                    IsChecked="{Binding IsSelected, RelativeSource={RelativeSource AncestorType=ListBoxItem}, Mode=OneWay}"/>
                          <StackPanel Grid.Column="1">
                            <TextBlock Text="{Binding Name}" FontWeight="SemiBold" TextTrimming="CharacterEllipsis"/>
                            <TextBlock Text="{Binding PrimarySmtpAddress}" FontFamily="{StaticResource Mono}" FontSize="11" Foreground="#5A6573" TextTrimming="CharacterEllipsis"/>
                            <TextBlock FontSize="11" Foreground="#5A6573">
                              <Run Text="{Binding TypeLabel, Mode=OneWay}"/><Run Text="{Binding MemberNote, Mode=OneWay}" Foreground="#1C7A3A"/>
                            </TextBlock>
                          </StackPanel>
                        </Grid>
                      </DataTemplate>
                    </ListBox.ItemTemplate>
                  </ListBox>
                  <StackPanel x:Name="AddLoading" Visibility="Collapsed" Margin="10,12,10,0">
                    <Border Height="11" Background="#E6EAEE" CornerRadius="3" Margin="0,0,90,8"/>
                    <Border Height="9" Background="#E6EAEE" CornerRadius="3" Margin="0,0,40,22"/>
                    <Border Height="11" Background="#E6EAEE" CornerRadius="3" Margin="0,0,120,8"/>
                    <Border Height="9" Background="#E6EAEE" CornerRadius="3" Margin="0,0,60,22"/>
                    <Border Height="11" Background="#E6EAEE" CornerRadius="3" Margin="0,0,70,8"/>
                    <Border Height="9" Background="#E6EAEE" CornerRadius="3" Margin="0,0,30,22"/>
                  </StackPanel>
                  <TextBlock x:Name="AddEmpty" Visibility="Collapsed" TextWrapping="Wrap" Foreground="#5A6573" Margin="10,14,10,0"/>
                  <StackPanel x:Name="AddError" Visibility="Collapsed" Margin="10,14,10,0">
                    <TextBlock x:Name="AddErrorText" TextWrapping="Wrap" Foreground="#B42318"/>
                    <Button x:Name="AddRetryBtn" Style="{StaticResource Btn}" Content="Réessayer" HorizontalAlignment="Left" Margin="0,10,0,0"/>
                  </StackPanel>
                </Grid>
              </DockPanel>
            </Border>
          </Grid>
        </DockPanel>
        </Border>
        </ScrollViewer>

        <!-- Formulaire : nouvelle politique -->
        <ScrollViewer x:Name="PolicyFormView" Visibility="Collapsed" VerticalScrollBarVisibility="Auto" HorizontalScrollBarVisibility="Disabled">
          <StackPanel Margin="28,22,28,28" MaxWidth="680" HorizontalAlignment="Left">
            <TextBlock x:Name="FTitle" Text="Nouvelle configuration d'accès" FontSize="22" FontWeight="SemiBold"/>
            <TextBlock TextWrapping="Wrap" Foreground="#5A6573" Margin="0,6,0,0"
                       Text="Limite les boîtes aux lettres qu'une application Entra peut lire ou modifier avec ses permissions « Application » (Microsoft Graph, EWS)."/>

            <TextBlock Text="Méthode" FontSize="15" FontWeight="SemiBold" Margin="0,26,0,10"/>
            <RadioButton x:Name="FMechRbac" GroupName="Mech" IsChecked="True" Style="{StaticResource ChoiceRadio}"
                         Tag="RBAC for Applications (recommandé)" Content="Un rôle Exchange (ex. Mail.Read) attribué à l'application, limité aux boîtes d'un groupe. Méthode qui remplace les Application Access Policies."/>
            <RadioButton x:Name="FMechAcl" GroupName="Mech" Style="{StaticResource ChoiceRadio}"
                         Tag="Application Access Policy (ACL)" Content="Ancienne méthode : restreint les permissions Mail.* déjà accordées à l'application dans Entra ID."/>

            <TextBlock Text="Application" FontSize="15" FontWeight="SemiBold" Margin="0,22,0,0"/>
            <TextBlock Text="Application Entra" FontWeight="SemiBold" Margin="0,12,0,0"/>
            <StackPanel Orientation="Horizontal" Margin="0,6,0,0">
              <Button x:Name="FEntraLoadBtn" Style="{StaticResource Btn}" Content="Charger les applications Entra ID" MinWidth="250"/>
              <Grid x:Name="FEntraPickPanel" Visibility="Collapsed" Width="600">
                <ComboBox x:Name="FEntraApp" Height="34" VerticalContentAlignment="Center" Padding="8,0" MaxDropDownHeight="380"
                          IsTextSearchEnabled="True" TextSearch.TextPath="DisplayName" AutomationProperties.Name="Application Entra">
                  <ComboBox.ItemTemplate>
                    <DataTemplate>
                      <Grid ToolTip="{Binding Tip}">
                        <Grid.ColumnDefinitions>
                          <ColumnDefinition Width="240"/>
                          <ColumnDefinition Width="Auto"/>
                          <ColumnDefinition Width="Auto"/>
                        </Grid.ColumnDefinitions>
                        <TextBlock Text="{Binding DisplayName}" FontWeight="SemiBold" TextTrimming="CharacterEllipsis" VerticalAlignment="Center"/>
                        <TextBlock Grid.Column="1" Text="{Binding AppId}" FontFamily="{StaticResource Mono}" FontSize="11" Foreground="#5A6573" Margin="12,0,0,0" VerticalAlignment="Center"/>
                        <Border Grid.Column="2" BorderBrush="{Binding TagBorder}" BorderThickness="1" CornerRadius="3" Padding="5,0" Margin="10,0,0,0" VerticalAlignment="Center">
                          <TextBlock Text="{Binding Configured}" FontSize="11" Foreground="#0E6B6B"/>
                        </Border>
                      </Grid>
                    </DataTemplate>
                  </ComboBox.ItemTemplate>
                </ComboBox>
                <TextBlock x:Name="FEntraPlaceholder" Text="Choisissez une application…" Foreground="#5A6573" Margin="10,0,0,0" VerticalAlignment="Center" IsHitTestVisible="False"/>
              </Grid>
              <Button x:Name="FEntraActionBtn" Style="{StaticResource GhostBtn}" Content="Actualiser" Visibility="Collapsed" Margin="6,0,0,0" FontWeight="Normal"/>
            </StackPanel>
            <TextBlock x:Name="FEntraStatus" Foreground="#5A6573" FontSize="12" Margin="0,4,0,0" TextWrapping="Wrap"/>

            <TextBlock Text="ID d'application (client)" FontWeight="SemiBold" Margin="0,14,0,0"/>
            <TextBox x:Name="FAppId" Style="{StaticResource Field}" FontFamily="{StaticResource Mono}" Margin="0,6,0,0" Width="400" HorizontalAlignment="Left"
                     AutomationProperties.HelpText="00000000-0000-0000-0000-000000000000"/>
            <TextBlock x:Name="FAppIdError" Visibility="Collapsed" Foreground="#B42318" FontSize="12" Margin="0,4,0,0" TextWrapping="Wrap"/>
            <TextBlock Text="Entra ID › Inscriptions d'applications › votre application › Vue d'ensemble." Foreground="#5A6573" FontSize="12" Margin="0,4,0,0" TextWrapping="Wrap"/>

            <StackPanel x:Name="FObjectIdPanel">
              <TextBlock Text="ID d'objet de l'application d'entreprise" FontWeight="SemiBold" Margin="0,14,0,0"/>
              <TextBox x:Name="FObjectId" Style="{StaticResource Field}" FontFamily="{StaticResource Mono}" Margin="0,6,0,0" Width="400" HorizontalAlignment="Left"
                       AutomationProperties.HelpText="00000000-0000-0000-0000-000000000000"/>
              <TextBlock x:Name="FObjectIdError" Visibility="Collapsed" Foreground="#B42318" FontSize="12" Margin="0,4,0,0" TextWrapping="Wrap"/>
              <TextBlock x:Name="FObjectIdHelp" Foreground="#5A6573" FontSize="12" Margin="0,4,0,0" TextWrapping="Wrap"
                         Text="Entra ID › Applications d'entreprise › votre application › Vue d'ensemble › ID d'objet. Ce n'est pas l'« ID d'objet » de la page Inscriptions d'applications."/>
            </StackPanel>

            <TextBlock x:Name="FDescLabel" Text="Nom affiché" FontWeight="SemiBold" Margin="0,14,0,0"/>
            <TextBox x:Name="FDescription" Style="{StaticResource Field}" Margin="0,6,0,0"/>
            <TextBlock x:Name="FDescHelp" Text="Nom affiché dans la liste des applications. Reprend le nom du groupe tant que vous ne le modifiez pas." Foreground="#5A6573" FontSize="12" Margin="0,4,0,0" TextWrapping="Wrap"/>

            <StackPanel x:Name="FRolePanel">
              <TextBlock Text="Rôle Exchange" FontWeight="SemiBold" Margin="0,14,0,0"/>
              <ComboBox x:Name="FRole" Height="32" Margin="0,6,0,0" Width="400" HorizontalAlignment="Left" VerticalContentAlignment="Center" Padding="8,0"
                        DisplayMemberPath="Label" AutomationProperties.Name="Rôle Exchange"/>
              <TextBlock Text="Permission accordée à l'application, uniquement sur les boîtes membres du groupe ci-dessous. Choisissez la même que celle dont l'application a besoin dans Entra." Foreground="#5A6573" FontSize="12" Margin="0,4,0,0" TextWrapping="Wrap"/>
            </StackPanel>

            <TextBlock Text="Groupe de portée" FontSize="15" FontWeight="SemiBold" Margin="0,28,0,0"/>
            <StackPanel Orientation="Horizontal" Margin="0,10,0,0">
              <RadioButton x:Name="FGroupNew" GroupName="GroupMode" Style="{StaticResource Segment}" Content="Créer un groupe" IsChecked="True"/>
              <RadioButton x:Name="FGroupExisting" GroupName="GroupMode" Style="{StaticResource Segment}" Content="Utiliser un groupe existant"/>
            </StackPanel>

            <StackPanel x:Name="FNewPanel">
              <TextBlock Text="Nom du groupe" FontWeight="SemiBold" Margin="0,14,0,0"/>
              <TextBox x:Name="FGroupName" Style="{StaticResource Field}" Margin="0,6,0,0" AutomationProperties.HelpText="ACL_NomApplication_Usage"/>
              <TextBlock x:Name="FGroupNameError" Visibility="Collapsed" Foreground="#B42318" FontSize="12" Margin="0,4,0,0" TextWrapping="Wrap"/>
              <Grid Margin="0,14,0,0">
                <Grid.ColumnDefinitions>
                  <ColumnDefinition Width="220"/>
                  <ColumnDefinition Width="16"/>
                  <ColumnDefinition Width="*"/>
                </Grid.ColumnDefinitions>
                <StackPanel>
                  <TextBlock Text="Alias" FontWeight="SemiBold"/>
                  <TextBox x:Name="FAlias" Style="{StaticResource Field}" Margin="0,6,0,0"/>
                </StackPanel>
                <StackPanel Grid.Column="2">
                  <TextBlock Text="Adresse e-mail du groupe" FontWeight="SemiBold"/>
                  <Grid Margin="0,6,0,0">
                    <Grid.ColumnDefinitions>
                      <ColumnDefinition Width="*"/>
                      <ColumnDefinition Width="Auto"/>
                      <ColumnDefinition Width="1.3*"/>
                    </Grid.ColumnDefinitions>
                    <TextBox x:Name="FSmtpLocal" Style="{StaticResource Field}" AutomationProperties.Name="Partie locale de l'adresse"/>
                    <TextBlock Grid.Column="1" Text="@" Margin="6,0" VerticalAlignment="Center" Foreground="#5A6573"/>
                    <ComboBox x:Name="FDomain" Grid.Column="2" Height="32" VerticalContentAlignment="Center" Padding="8,0" AutomationProperties.Name="Domaine"/>
                  </Grid>
                </StackPanel>
              </Grid>
              <TextBlock x:Name="FAliasError" Visibility="Collapsed" Foreground="#B42318" FontSize="12" Margin="0,4,0,0" TextWrapping="Wrap"/>
              <TextBlock Text="Alias et adresse sont déduits du nom ; vous pouvez les modifier." Foreground="#5A6573" FontSize="12" Margin="0,4,0,0" TextWrapping="Wrap"/>
              <CheckBox x:Name="FHide" IsChecked="True" Margin="0,14,0,0" Content="Masquer le groupe du carnet d'adresses (recommandé : il ne sert qu'aux droits)"/>
            </StackPanel>

            <StackPanel x:Name="FExistingPanel" Visibility="Collapsed">
              <TextBlock Text="Groupe de sécurité à extension messagerie" FontWeight="SemiBold" Margin="0,14,0,0"/>
              <ComboBox x:Name="FExisting" Height="32" Margin="0,6,0,0" VerticalContentAlignment="Center" Padding="8,0"
                        DisplayMemberPath="Label" IsTextSearchEnabled="True" TextSearch.TextPath="Name" AutomationProperties.Name="Groupe existant"/>
              <TextBlock x:Name="FExistingStatus" Foreground="#5A6573" FontSize="12" Margin="0,4,0,0" TextWrapping="Wrap"/>
              <TextBlock x:Name="FExistingNote" Foreground="#5A6573" FontSize="12" Margin="0,4,0,0" TextWrapping="Wrap"/>
            </StackPanel>

            <StackPanel x:Name="FAccessPanel">
              <TextBlock Text="Type d'accès" FontSize="15" FontWeight="SemiBold" Margin="0,28,0,10"/>
              <RadioButton x:Name="FRestrict" GroupName="Right" IsChecked="True" Style="{StaticResource ChoiceRadio}"
                           Tag="Restreindre l'application à ce groupe (RestrictAccess)" Content="L'application n'accède qu'aux boîtes membres du groupe. C'est le cas habituel."/>
              <RadioButton x:Name="FDeny" GroupName="Right" Style="{StaticResource ChoiceRadio}"
                           Tag="Exclure ce groupe (DenyAccess)" Content="L'application accède à toutes les boîtes du tenant, sauf celles membres du groupe."/>
            </StackPanel>

            <Border x:Name="FRbacWarn" Background="#FFF3D6" CornerRadius="4" Padding="12,10" Margin="0,22,0,0">
              <TextBlock TextWrapping="Wrap" Foreground="#3D2A00">
                <Bold>Étape suivante, dans Entra ID.</Bold> Le rôle RBAC s'ajoute aux permissions accordées dans Entra : tant que l'application garde la permission Mail.* « Application » avec consentement administrateur, elle accède toujours à toutes les boîtes. Retirez-la ensuite dans Inscriptions d'applications › Autorisations de l'API.
              </TextBlock>
            </Border>

            <TextBlock Text="Commandes qui seront exécutées" FontWeight="SemiBold" Margin="0,22,0,6"/>
            <Border Background="#F4F6F8" BorderBrush="#D9DEE4" BorderThickness="1" CornerRadius="4" Padding="12,10">
              <TextBlock x:Name="FPreview" FontFamily="{StaticResource Mono}" FontSize="12" TextWrapping="Wrap"/>
            </Border>

            <Border x:Name="FError" Visibility="Collapsed" Background="#FDECEA" CornerRadius="4" Padding="12,10" Margin="0,16,0,0">
              <TextBlock x:Name="FErrorText" TextWrapping="Wrap" Foreground="#B42318"/>
            </Border>
            <StackPanel Orientation="Horizontal" HorizontalAlignment="Right" Margin="0,22,0,0">
              <Button x:Name="FCancelBtn" Style="{StaticResource GhostBtn}" Content="Annuler"/>
              <Button x:Name="FSubmitBtn" Style="{StaticResource PrimaryBtn}" Content="Créer la politique" MinWidth="170" Height="36" Margin="8,0,0,0"/>
            </StackPanel>
          </StackPanel>
        </ScrollViewer>
      </Grid>
    </Grid>

    <!-- Journal des commandes -->
    <Border x:Name="LogPanel" Grid.Row="2" Visibility="Collapsed" Height="190" Background="#FFFFFF" BorderBrush="#D9DEE4" BorderThickness="0,1,0,0">
      <DockPanel>
        <Grid DockPanel.Dock="Top" Margin="16,6,10,2">
          <TextBlock Text="Journal des commandes PowerShell exécutées" FontWeight="SemiBold" VerticalAlignment="Center"/>
          <StackPanel Orientation="Horizontal" HorizontalAlignment="Right">
            <Button x:Name="CopyLogBtn" Style="{StaticResource GhostBtn}" Content="Copier" Height="26" FontWeight="Normal"/>
            <Button x:Name="ClearLogBtn" Style="{StaticResource GhostBtn}" Content="Effacer" Height="26" FontWeight="Normal" Margin="4,0,0,0"/>
          </StackPanel>
        </Grid>
        <TextBox x:Name="LogBox" IsReadOnly="True" BorderThickness="0" FontFamily="{StaticResource Mono}" FontSize="12" Padding="12,2,12,8"
                 VerticalScrollBarVisibility="Auto" HorizontalScrollBarVisibility="Auto" TextWrapping="NoWrap" Background="#FFFFFF" Foreground="#1F2A37"/>
      </DockPanel>
    </Border>

    <!-- Barre d'état -->
    <Border Grid.Row="3" Background="#FFFFFF" BorderBrush="#D9DEE4" BorderThickness="0,1,0,0">
      <DockPanel Margin="16,0,8,0">
        <Button x:Name="ToggleLogBtn" DockPanel.Dock="Right" Style="{StaticResource GhostBtn}" Height="26" FontWeight="Normal" Content="Journal des commandes (0)"/>
        <Grid x:Name="Spinner" DockPanel.Dock="Left" Width="14" Height="14" Margin="0,0,8,0" Visibility="Collapsed" RenderTransformOrigin="0.5,0.5">
          <Grid.RenderTransform><RotateTransform Angle="0"/></Grid.RenderTransform>
          <Ellipse Stroke="#D9DEE4" StrokeThickness="2"/>
          <Path Stroke="#0E6B6B" StrokeThickness="2" Data="M7,1 A6,6 0 0 1 13,7"/>
          <Grid.Triggers>
            <EventTrigger RoutedEvent="FrameworkElement.Loaded">
              <BeginStoryboard>
                <Storyboard>
                  <DoubleAnimation Storyboard.TargetProperty="(UIElement.RenderTransform).(RotateTransform.Angle)" From="0" To="360" Duration="0:0:0.9" RepeatBehavior="Forever"/>
                </Storyboard>
              </BeginStoryboard>
            </EventTrigger>
          </Grid.Triggers>
        </Grid>
        <TextBlock x:Name="StatusText" Text="Prêt." Foreground="#5A6573" VerticalAlignment="Center" TextTrimming="CharacterEllipsis"/>
      </DockPanel>
    </Border>

    <!-- Confirmation des actions destructives -->
    <Grid x:Name="Overlay" Grid.RowSpan="4" Visibility="Collapsed" Background="#991F2A37">
      <Border Width="540" VerticalAlignment="Center" HorizontalAlignment="Center" Background="#FFFFFF" CornerRadius="6" Padding="24,22">
        <StackPanel>
          <TextBlock x:Name="ConfirmTitle" FontSize="17" FontWeight="SemiBold" TextWrapping="Wrap"/>
          <TextBlock x:Name="ConfirmBody" TextWrapping="Wrap" Margin="0,10,0,0"/>
          <Border x:Name="ConfirmListBox" Background="#F4F6F8" CornerRadius="4" Padding="12,8" Margin="0,12,0,0">
            <TextBlock x:Name="ConfirmList" FontFamily="{StaticResource Mono}" FontSize="12" TextWrapping="Wrap"/>
          </Border>
          <StackPanel x:Name="ConfirmTypePanel" Margin="0,14,0,0">
            <TextBlock x:Name="ConfirmTypeLabel" FontWeight="SemiBold" TextWrapping="Wrap"/>
            <TextBox x:Name="ConfirmTypeBox" Style="{StaticResource Field}" Margin="0,6,0,0"/>
          </StackPanel>
          <StackPanel Orientation="Horizontal" HorizontalAlignment="Right" Margin="0,22,0,0">
            <Button x:Name="ConfirmCancelBtn" Style="{StaticResource Btn}" Content="Annuler"/>
            <Button x:Name="ConfirmOkBtn" Style="{StaticResource DangerBtn}" Margin="8,0,0,0" MinWidth="140"/>
          </StackPanel>
        </StackPanel>
      </Border>
    </Grid>
  </Grid>
</Window>
'@
#endregion

#region ---------- Création de la fenêtre ----------
$Window = [Windows.Markup.XamlReader]::Load((New-Object System.Xml.XmlNodeReader $Xaml))
$UI = @{}
$xamlNs = New-Object System.Xml.XmlNamespaceManager $Xaml.NameTable
$xamlNs.AddNamespace('x', 'http://schemas.microsoft.com/winfx/2006/xaml')
foreach ($node in $Xaml.SelectNodes('//*[@x:Name]', $xamlNs)) {
    $name = $node.GetAttribute('Name', 'http://schemas.microsoft.com/winfx/2006/xaml')
    $element = $Window.FindName($name)
    if ($element) { $UI[$name] = $element }
}

$workArea = [System.Windows.SystemParameters]::WorkArea
$Window.Width = [Math]::Min(1360, $workArea.Width - 40)
$Window.Height = [Math]::Min(840, $workArea.Height - 40)

# Icône de l'appli (déposée à côté du script par l'exe, ou créée par Creer-Exe) ; sinon celle de PowerShell.
$AppIconPath = Join-Path $PSScriptRoot 'app.ico'
if (Test-Path $AppIconPath) {
    try { $Window.Icon = [System.Windows.Media.Imaging.BitmapFrame]::Create([Uri]$AppIconPath) } catch { }
}
if ($LauncherPath -and $script:ShellReady) {
    $Window.Add_SourceInitialized({
            try {
                $hwnd = (New-Object System.Windows.Interop.WindowInteropHelper $Window).Handle
                $relaunch = '"' + $LauncherPath + '"'
                $appId = 'GestionAccesBoites.App'
                $name = 'Accès des applications aux boîtes aux lettres'
                if ($Demo) { $relaunch += ' -Demo'; $appId += '.Demo'; $name += ' (démo)' }
                # Format « chemin,index » obligatoire : un chemin seul donne une icône vierge dans la barre des tâches.
                $iconResource = $LauncherPath + ',0'
                [AclShell]::SetTaskbarIdentity($hwnd, $appId, $relaunch, $name, $iconResource)
            }
            catch { }
        })
}

$App = @{
    Demo             = [bool]$Demo
    Runspace         = $null
    Queue            = New-Object System.Collections.Queue
    Current          = $null
    Env              = $null
    Session          = $null
    Policies         = $null   # $null = pas encore chargées ; @() = tenant sans politique
    Selected         = $null
    Scope            = $null
    Members          = @()
    FormOpen         = $false
    Form             = @{}
    OpenAddAfterLoad = $false
    SearchSeq        = 0
    Confirm          = $null
    LastStatus       = $null
    LogCount         = 0
    LogVisible       = $false
    EmptyAction      = $null
    RbacTarget       = $null   # groupe de portée RBAC dont les boîtes sont affichées
    PickerSuppress   = $false
    Entra            = $null   # applications d'entreprise lues dans Entra ID (Microsoft Graph)
    Graph            = $null   # processus Microsoft Graph (session)
    EntraChecks      = $null
}
$BrushConverter = New-Object System.Windows.Media.BrushConverter

# Rôles d'application Exchange proposés (préfixe « Application » dans Exchange).
$RbacRoleCatalog = @(
    @('Mail.Read', 'lire les messages'),
    @('Mail.ReadBasic', 'lire les messages sans corps ni pièces jointes'),
    @('Mail.ReadWrite', 'lire et modifier les messages'),
    @('Mail.Send', 'envoyer des messages'),
    @('MailboxSettings.Read', 'lire les paramètres de boîte'),
    @('MailboxSettings.ReadWrite', 'lire et modifier les paramètres de boîte'),
    @('Calendars.Read', 'lire les calendriers'),
    @('Calendars.ReadWrite', 'lire et modifier les calendriers'),
    @('Contacts.Read', 'lire les contacts'),
    @('Contacts.ReadWrite', 'lire et modifier les contacts'),
    @('EWS.AccessAsApp', 'accès EWS en tant qu''application'),
    @('SMTP.SendAsApp', 'envoi SMTP en tant qu''application'),
    @('Mail Full Access', 'lire, modifier et envoyer des messages'),
    @('Exchange Full Access', 'messagerie, calendriers, contacts et paramètres')
) | ForEach-Object { [pscustomobject]@{ Role = "Application $($_[0])"; Short = $_[0]; Label = "$($_[0]) — $($_[1])" } }
#endregion

#region ---------- Utilitaires d'affichage ----------
function Get-Brush([string]$Hex) { $BrushConverter.ConvertFromString($Hex) }

function Show-El($Element, [bool]$Visible) {
    $Element.Visibility = if ($Visible) { [System.Windows.Visibility]::Visible } else { [System.Windows.Visibility]::Collapsed }
}

function Get-Plural([int]$Count, [string]$Singular, [string]$Plural) {
    if ($Count -gt 1) { "$Count $Plural" } else { "$Count $Singular" }
}

function Get-TypeLabel([string]$Type) {
    switch ($Type) {
        'SharedMailbox' { 'Partagée' }
        'UserMailbox' { 'Utilisateur' }
        'RoomMailbox' { 'Salle' }
        'EquipmentMailbox' { 'Équipement' }
        'MailUniversalSecurityGroup' { 'Groupe de sécurité' }
        'GroupMailbox' { 'Groupe Microsoft 365' }
        'MailUser' { 'Utilisateur externe' }
        default { if ($Type) { $Type } else { '—' } }
    }
}

function Write-Log([string]$Text, [string]$Kind = 'info') {
    $stamp = (Get-Date).ToString('HH:mm:ss')
    $prefix = if ($Kind -eq 'cmd') { 'PS> ' } else { '    ' }
    $UI.LogBox.AppendText("[$stamp] $prefix$Text`r`n")
    $UI.LogBox.ScrollToEnd()
    $App.LogCount++
    Update-LogToggle
}

function Update-LogToggle {
    $UI.ToggleLogBtn.Content = if ($App.LogVisible) { "Masquer le journal ($($App.LogCount))" } else { "Journal des commandes ($($App.LogCount))" }
}

function Show-Log([bool]$Visible) {
    $App.LogVisible = $Visible
    Show-El $UI.LogPanel $Visible
    Update-LogToggle
    if ($Visible) {
        $UI.LogPanel.UpdateLayout()
        $UI.LogBox.ScrollToEnd()
    }
}

function Show-Status {
    if ($App.Current) { return }
    Show-El $UI.Spinner $false
    $status = $App.LastStatus
    if (-not $status) {
        $UI.StatusText.Text = 'Prêt.'
        $UI.StatusText.Foreground = Get-Brush '#5A6573'
        return
    }
    switch ($status.Kind) {
        'success' { $glyph = '✓  '; $color = '#1C7A3A' }
        'error' { $glyph = '✕  '; $color = '#B42318' }
        'warn' { $glyph = '⚠  '; $color = '#8A5300' }
        default { $glyph = ''; $color = '#5A6573' }
    }
    $UI.StatusText.Text = $glyph + $status.Text
    $UI.StatusText.Foreground = Get-Brush $color
}

function Set-Status([string]$Text, [string]$Kind = 'info') {
    $App.LastStatus = @{ Text = $Text; Kind = $Kind }
    Show-Status
}

function Set-Busy([string]$Text) {
    if ($Text) {
        Show-El $UI.Spinner $true
        $UI.StatusText.Text = $Text
        $UI.StatusText.Foreground = Get-Brush '#5A6573'
    }
    else { Show-Status }
}

function Set-FieldError($Box, $Label, [string]$Message) {
    if ($Message) {
        $Box.Tag = 'error'
        $Label.Text = $Message
        Show-El $Label $true
    }
    else {
        $Box.Tag = $null
        Show-El $Label $false
    }
}
#endregion

#region ---------- File d'attente des commandes Exchange (runspace en arrière-plan) ----------
function Start-Worker {
    $runspace = [runspacefactory]::CreateRunspace()
    $runspace.ApartmentState = [System.Threading.ApartmentState]::STA
    $runspace.ThreadOptions = [System.Management.Automation.Runspaces.PSThreadOptions]::ReuseThread
    $runspace.Open()
    $init = [powershell]::Create()
    $init.Runspace = $runspace
    [void]$init.AddScript($BackendScript).Invoke()
    if ($App.Demo) {
        $init.Commands.Clear()
        [void]$init.AddScript($DemoScript).Invoke()
    }
    if ($init.Streams.Error.Count) { throw $init.Streams.Error[0] }
    $init.Dispose()
    $App.Runspace = $runspace
}

function Invoke-Backend {
    param([string]$Name, [hashtable]$Arguments = @{}, [scriptblock]$OnDone, $Context, [string]$Busy = 'Traitement en cours…')
    $App.Queue.Enqueue([pscustomobject]@{
            Name = $Name; Arguments = $Arguments; OnDone = $OnDone; Context = $Context; Busy = $Busy
            PS = $null; Handle = $null; InfoIndex = 0; WarnIndex = 0
        })
    Start-NextJob
}

function Start-NextJob {
    if ($App.Current -or $App.Queue.Count -eq 0) { return }
    $job = $App.Queue.Dequeue()
    $ps = [powershell]::Create()
    $ps.Runspace = $App.Runspace
    [void]$ps.AddCommand('Invoke-AclCommand').AddParameter('Name', $job.Name).AddParameter('Arguments', $job.Arguments)
    $job.PS = $ps
    $job.Handle = $ps.BeginInvoke()
    $App.Current = $job
    Set-Busy $job.Busy
}

function Receive-JobStreams($Job) {
    $info = $Job.PS.Streams.Information
    while ($Job.InfoIndex -lt $info.Count) {
        $record = $info[$Job.InfoIndex]
        $Job.InfoIndex++
        if ($record.Tags -contains 'CMD') { Write-Log ([string]$record.MessageData) 'cmd' }
        else {
            $message = [string]$record.MessageData
            Write-Log $message 'info'
            if ($UI.ConnectHint.Visibility -eq 'Visible' -and $message -match 'devicelogin|code') { $UI.ConnectHint.Text = $message }
        }
    }
    $warnings = $Job.PS.Streams.Warning
    while ($Job.WarnIndex -lt $warnings.Count) {
        Write-Log ('⚠ ' + $warnings[$Job.WarnIndex].Message) 'warn'
        $Job.WarnIndex++
    }
}

function Complete-Job {
    $job = $App.Current
    $result = $null
    try {
        $output = $job.PS.EndInvoke($job.Handle)
        if ($output.Count) { $result = $output[0] }
    }
    catch {
        $inner = $_.Exception
        while ($inner.InnerException) { $inner = $inner.InnerException }
        $result = [pscustomobject]@{ Ok = $false; Data = $null; Error = $inner.Message }
    }
    if (-not $result) { $result = [pscustomobject]@{ Ok = $false; Data = $null; Error = "La commande $($job.Name) n'a renvoyé aucun résultat." } }
    Receive-JobStreams $job
    $job.PS.Dispose()
    $App.Current = $null
    Set-Busy $null
    if (-not $result.Ok) { Write-Log ('✕ ' + $result.Error) 'err' }
    try {
        if ($job.OnDone) { & $job.OnDone $result $job.Context }
    }
    catch {
        Write-Log ("✕ Erreur interne de l'interface : " + $_.Exception.Message) 'err'
    }
    finally {
        Start-NextJob
    }
}

$App.Timer = New-Object System.Windows.Threading.DispatcherTimer
$App.Timer.Interval = [TimeSpan]::FromMilliseconds(100)
$App.Timer.Add_Tick({
        if ($App.Graph.Process) { Receive-Graph }
        if ($App.Entra.InstallProcess) { Receive-EntraInstall }
        $job = $App.Current
        if (-not $job) { return }
        Receive-JobStreams $job
        if ($job.Handle.IsCompleted) { Complete-Job }
    })
#endregion

#region ---------- Connexion ----------
function Set-ConnectFormEnabled([bool]$Enabled) {
    foreach ($c in @($UI.UpnBox, $UI.AuthDefault, $UI.AuthBrowser, $UI.AuthDevice, $UI.ConnectBtn)) { $c.IsEnabled = $Enabled }
}

function Update-EnvironmentView($Result) {
    $UI.ConnectBtn.Content = 'Se connecter'
    if (-not $Result.Ok) {
        $UI.ConnectErrorText.Text = "Impossible de charger le module ExchangeOnlineManagement : $($Result.Error)"
        Show-El $UI.ConnectError $true
        Set-ConnectFormEnabled $true
        return
    }
    $envInfo = $Result.Data
    $App.Env = $envInfo
    $edition = if ($envInfo.PSEdition -eq 'Core') { 'PowerShell' } else { 'Windows PowerShell' }
    if (-not $envInfo.ModuleInstalled) {
        Show-El $UI.ModulePanel $true
        Show-El $UI.ConnectForm $false
        $UI.EnvText.Text = "$edition $($envInfo.PSVersion)"
        return
    }
    Show-El $UI.ModulePanel $false
    Show-El $UI.ConnectForm $true
    Show-El $UI.AuthBrowser $envInfo.CanDisableWam
    Show-El $UI.AuthDevice $envInfo.CanUseDevice
    $UI.EnvText.Text = "Module ExchangeOnlineManagement $($envInfo.ModuleVersion)  ·  $edition $($envInfo.PSVersion)"
    Set-ConnectFormEnabled $true
    [void]$UI.UpnBox.Focus()
}

function Initialize-Environment {
    Set-ConnectFormEnabled $false
    $UI.ConnectBtn.Content = 'Chargement du module…'
    Invoke-Backend -Name 'Get-AclEnvironment' -Busy 'Chargement du module ExchangeOnlineManagement…' -OnDone {
        param($r)
        Update-EnvironmentView $r
    }
}

function Install-ExchangeModule {
    $UI.InstallBtn.IsEnabled = $false
    $UI.InstallBtn.Content = 'Installation…'
    Show-El $UI.ModuleError $false
    Invoke-Backend -Name 'Install-AclModule' -Busy 'Installation du module ExchangeOnlineManagement (1 à 2 minutes)…' -OnDone {
        param($r)
        $UI.InstallBtn.IsEnabled = $true
        $UI.InstallBtn.Content = 'Installer le module'
        if (-not $r.Ok) {
            $UI.ModuleError.Text = "L'installation a échoué : $($r.Error) Vous pouvez aussi lancer vous-même : Install-Module ExchangeOnlineManagement -Scope CurrentUser"
            Show-El $UI.ModuleError $true
            return
        }
        Set-Status 'Module ExchangeOnlineManagement installé.' 'success'
        Update-EnvironmentView $r
    }
}

function Start-Connect {
    $upn = $UI.UpnBox.Text.Trim()
    if ($upn -and $upn -notmatch '^[^@\s]+@[^@\s]+\.[^@\s]+$') {
        Set-FieldError $UI.UpnBox $UI.UpnError "Saisissez une adresse complète (par ex. admin@contoso.onmicrosoft.com) ou laissez le champ vide."
        return
    }
    Set-FieldError $UI.UpnBox $UI.UpnError $null
    $method = if ($UI.AuthBrowser.IsChecked) { 'Browser' } elseif ($UI.AuthDevice.IsChecked) { 'Device' } else { 'Default' }
    Show-El $UI.ConnectError $false
    Set-ConnectFormEnabled $false
    $UI.ConnectBtn.Content = 'Connexion…'
    $visibleConsole = -not $script:ShellReady -or [AclShell]::HasVisibleConsole()
    $UI.ConnectHint.Text = switch ($method) {
        'Browser' { "Terminez l'authentification dans le navigateur qui vient de s'ouvrir." }
        'Device' {
            if ($visibleConsole) { "Le code de connexion et l'adresse à ouvrir s'affichent dans le journal ci-dessous (ou dans la fenêtre PowerShell)." }
            else { "Le code de connexion et l'adresse à ouvrir s'affichent dans le journal ci-dessous." }
        }
        default { "Terminez l'authentification dans la fenêtre Microsoft qui vient de s'ouvrir. Elle peut apparaître derrière cette fenêtre." }
    }
    Show-El $UI.ConnectHint $true
    if ($method -eq 'Device') { Show-Log $true }
    if ($script:ShellReady) {
        try { [AclShell]::MoveHiddenConsoleUnder((New-Object System.Windows.Interop.WindowInteropHelper $Window).Handle) } catch { }
    }
    Invoke-Backend -Name 'Connect-AclTenant' -Arguments @{ UserPrincipalName = $upn; Method = $method } -Busy 'Connexion à Exchange Online…' -OnDone {
        param($r)
        $UI.ConnectBtn.Content = 'Se connecter'
        Set-ConnectFormEnabled $true
        Show-El $UI.ConnectHint $false
        if (-not $r.Ok) {
            $UI.ConnectErrorText.Text = "La connexion a échoué : $($r.Error)`nSi la fenêtre de connexion ne s'ouvre pas, choisissez « Navigateur web » puis réessayez."
            Show-El $UI.ConnectError $true
            Set-Status 'La connexion à Exchange Online a échoué.' 'error'
            return
        }
        $App.Session = $r.Data
        Update-Header
        Set-View 'main'
        Set-RightPane 'none'
        Set-Status "Connecté au tenant $($r.Data.Tenant)." 'success'
        Update-PolicyList
    }
}

function Update-Header {
    if ($App.Session) {
        $UI.ConnDot.Fill = Get-Brush '#1C7A3A'
        $UI.ConnText.Text = $App.Session.UserPrincipalName
        $UI.ConnText.Foreground = Get-Brush '#1F2A37'
        $sameDomain = $App.Session.Tenant -and $App.Session.UserPrincipalName -like "*@$($App.Session.Tenant)"
        $UI.TenantText.Text = if ($sameDomain) { '' } else { $App.Session.Tenant }
        Show-El $UI.DisconnectBtn $true
    }
    else {
        $UI.ConnDot.Fill = Get-Brush '#B8C0CA'
        $UI.ConnText.Text = 'Non connecté'
        $UI.ConnText.Foreground = Get-Brush '#5A6573'
        $UI.TenantText.Text = ''
        Show-El $UI.DisconnectBtn $false
    }
}

function Reset-Session {
    Stop-GraphSession -Silent
    if ($App.Entra.InstallProcess) { try { $App.Entra.InstallProcess.Kill() } catch { } }
    $App.Entra = New-EntraState
    $App.EntraChecks = @{}
    $App.Session = $null
    $App.Selected = $null
    $App.Policies = $null
    $App.Scope = $null
    $App.RbacTarget = $null
    $App.Members = @()
    $App.FormOpen = $false
    $UI.PolicyList.ItemsSource = $null
    Show-El $UI.RbacNotice $false
    Update-Header
    Set-View 'connect'
    Set-RightPane 'none'
}

function Set-View([string]$View) {
    Show-El $UI.ConnectView ($View -eq 'connect')
    Show-El $UI.MainView ($View -eq 'main')
}

function Set-RightPane([string]$Mode) {
    if ($null -eq $App.Policies) {
        $UI.NoSelTitle.Text = 'Chargement des applications…'
        $UI.NoSelText.Text = ''
    }
    elseif ($App.Policies.Count) {
        $UI.NoSelTitle.Text = 'Choisissez une application dans la liste'
        $UI.NoSelText.Text = "Vous verrez les boîtes aux lettres auxquelles elle a accès (ou dont elle est exclue), et pourrez en ajouter, en retirer et tester l'accès."
    }
    else {
        $UI.NoSelTitle.Text = 'Aucune application encadrée pour le moment'
        $UI.NoSelText.Text = "Créez une configuration (rôle RBAC ou politique ACL) pour limiter les boîtes aux lettres auxquelles une application Entra peut accéder : bouton « Nouvelle configuration » à gauche."
    }
    Show-El $UI.NoSelection ($Mode -eq 'none')
    Show-El $UI.DetailView ($Mode -eq 'detail')
    Show-El $UI.PolicyFormView ($Mode -eq 'form')
}
#endregion

#region ---------- Politiques ----------
function ConvertTo-PolicyItem($Policy) {
    $restrict = $Policy.AccessRight -eq 'RestrictAccess'
    [pscustomobject]@{
        Kind             = 'ACL'
        KindFg           = '#5A6573'
        Identity         = $Policy.Identity
        AppId            = $Policy.AppId
        Description      = $Policy.Description
        AccessRight      = $Policy.AccessRight
        ScopeName        = $Policy.ScopeName
        ScopeIdentity    = $Policy.ScopeIdentity
        ScopeIdentityRaw = $Policy.ScopeIdentityRaw
        Title            = if ($Policy.Description) { $Policy.Description } else { $Policy.ScopeName }
        AccessLabel      = if ($restrict) { 'Restreint au groupe' } else { 'Groupe exclu' }
        BadgeBg          = if ($restrict) { '#E6EAEE' } else { '#FFF3D6' }
        BadgeFg          = if ($restrict) { '#1F2A37' } else { '#8A5300' }
        WarnText         = if ($Policy.IsValid -eq $false) { '⚠ Politique invalide (groupe supprimé ?)' } else { '' }
    }
}

function Get-GroupNameFromDn([string]$Dn) {
    if ($Dn -match '^CN=((?:\\.|[^,])+)') { return ($Matches[1] -replace '\\(.)', '$1') }
    $Dn
}

function New-RbacRoleRow($Role) {
    $groupName = if (-not $Role.GroupId) { $null } elseif ($Role.ScopeKind -eq 'Group') { $Role.GroupId } else { Get-GroupNameFromDn $Role.GroupId }
    $scopeText = switch ($Role.ScopeKind) {
        'Custom' { if ($groupName) { "Groupe $groupName   ·   portée $($Role.ScopeName)" } else { "Portée $($Role.ScopeName) (filtre personnalisé)" } }
        'Group' { "Groupe $groupName" }
        'AU' { "Unité administrative $($Role.ScopeName)" }
        default { "Toute l'organisation : aucune restriction" }
    }
    [pscustomobject]@{
        Name      = $Role.Name
        Role      = $Role.Role
        ShortRole = $Role.Role -replace '^Application ', ''
        ScopeKind = $Role.ScopeKind
        ScopeName = $Role.ScopeName
        GroupId   = $Role.GroupId
        GroupName = $groupName
        ScopeText = $scopeText
        ScopeFg   = if ($Role.ScopeKind -eq 'Org') { '#B42318' } else { '#5A6573' }
        ScopeTip  = if ($Role.ScopeFilter) { "Filtre de la portée : $($Role.ScopeFilter)" } else { $scopeText }
    }
}

function ConvertTo-RbacItem($Principal) {
    $roles = @(@($Principal.Roles) | Where-Object { $_ } | ForEach-Object { New-RbacRoleRow $_ } | Sort-Object ShortRole)
    $orgWide = @($roles | Where-Object { $_.ScopeKind -eq 'Org' }).Count
    $groups = @($roles | Where-Object { $_.GroupName } | ForEach-Object { $_.GroupName } | Select-Object -Unique)
    $title = if ($Principal.DisplayName) { $Principal.DisplayName } else { $Principal.AppId }
    $warn = -not $roles.Count -or $orgWide
    [pscustomobject]@{
        Kind             = 'RBAC'
        KindFg           = '#0E6B6B'
        Identity         = 'rbac:' + $(if ($Principal.ObjectId) { $Principal.ObjectId } else { $Principal.AppId })
        SpIdentity       = $Principal.Identity
        ObjectId         = $Principal.ObjectId
        AppId            = $Principal.AppId
        Description      = $Principal.DisplayName
        AccessRight      = ''
        Roles            = $roles
        ScopeName        = if ($groups.Count) { $groups -join ', ' } elseif ($roles.Count) { $roles[0].ScopeText } else { '' }
        ScopeIdentity    = $null
        ScopeIdentityRaw = $null
        Title            = $title
        AccessLabel      = if ($roles.Count -eq 1) { $roles[0].ShortRole } elseif ($roles.Count) { "$($roles.Count) rôles" } else { 'Aucun rôle' }
        BadgeBg          = if ($warn) { '#FFF3D6' } else { '#E6EAEE' }
        BadgeFg          = if ($warn) { '#8A5300' } else { '#1F2A37' }
        WarnText         = if ($orgWide) { "⚠ Rôle sur toute l'organisation" } elseif (-not $roles.Count) { '⚠ Aucun rôle attribué' } else { '' }
    }
}

# Autres configurations qui utilisent le même groupe (une migration ACL → RBAC réutilise le groupe).
function Get-GroupUsers([string]$GroupName, [string]$ExceptIdentity) {
    if (-not $GroupName) { return @() }
    @($App.Policies | Where-Object {
            $_.Identity -ne $ExceptIdentity -and (
                ($_.Kind -eq 'ACL' -and $_.ScopeName -eq $GroupName) -or
                ($_.Kind -eq 'RBAC' -and @($_.Roles | Where-Object { $_.GroupName -eq $GroupName }).Count))
        } | ForEach-Object { "$($_.Title) ($($_.Kind))" })
}

function Update-PolicyList {
    param([string]$SelectIdentity, [hashtable]$SelectMatch)
    Show-El $UI.PolicySkeleton $true
    Show-El $UI.PolicyList $false
    Show-El $UI.PolicyEmpty $false
    Show-El $UI.PolicyError $false
    $UI.PolicyCount.Text = ''
    Invoke-Backend -Name 'Get-AclInventory' -Busy "Chargement des politiques ACL et des rôles RBAC…" -Context @{ Select = $SelectIdentity; Match = $SelectMatch } -OnDone {
        param($r, $ctx)
        Show-El $UI.PolicySkeleton $false
        if (-not $r.Ok) {
            $UI.PolicyErrorText.Text = $r.Error
            Show-El $UI.PolicyError $true
            Show-El $UI.RbacNotice $false
            if (-not $App.FormOpen -and -not $App.Selected) { Set-RightPane 'blank' }
            return
        }
        $acl = @(@($r.Data.Policies) | Where-Object { $_ } | ForEach-Object { ConvertTo-PolicyItem $_ })
        $rbac = @(@($r.Data.Rbac) | Where-Object { $_ } | ForEach-Object { ConvertTo-RbacItem $_ })
        $items = @(@($acl) + @($rbac) | Sort-Object Title)
        $App.Policies = $items
        if ($r.Data.RbacError) {
            $UI.RbacNoticeText.Text = "Rôles RBAC non chargés : $($r.Data.RbacError) Les politiques ACL sont affichées normalement."
        }
        Show-El $UI.RbacNotice ([bool]$r.Data.RbacError)
        $UI.PolicyCount.Text = "$($items.Count)"
        Show-El $UI.NewPolicyBtn ($items.Count -gt 0)
        if (-not $items.Count) {
            $UI.PolicyList.ItemsSource = $null
            Show-El $UI.PolicyEmpty $true
            if (-not $App.FormOpen) { $App.Selected = $null; Set-RightPane 'none' }
            return
        }
        Show-El $UI.PolicyList $true
        $UI.PolicyList.ItemsSource = [object[]]$items
        $target = $null
        if ($ctx.Match -and $ctx.Match.Kind -eq 'RBAC') { $target = $items | Where-Object { $_.Kind -eq 'RBAC' -and $_.AppId -eq $ctx.Match.AppId } | Select-Object -First 1 }
        elseif ($ctx.Match) { $target = $items | Where-Object { $_.Kind -eq 'ACL' -and $_.AppId -eq $ctx.Match.AppId -and $_.ScopeName -eq $ctx.Match.ScopeName } | Select-Object -First 1 }
        if (-not $target -and $ctx.Select) { $target = $items | Where-Object { $_.Identity -eq $ctx.Select } | Select-Object -First 1 }
        if (-not $target -and -not $App.FormOpen) { $target = $items[0] }
        if ($target) { $UI.PolicyList.SelectedItem = $target }
        elseif (-not $App.FormOpen) { Set-RightPane 'none' }
    }
}

function Show-Policy($Policy) {
    $App.Selected = $Policy
    $App.Scope = $null
    $App.RbacTarget = $null
    $App.Members = @()
    $App.FormOpen = $false
    Set-RightPane 'detail'
    $isRbac = $Policy.Kind -eq 'RBAC'
    $UI.DetailTitle.Text = $Policy.Title
    $UI.DetailAppId.Text = $Policy.AppId
    $UI.DetailObjectId.Text = if ($isRbac) { $Policy.ObjectId } else { '' }
    Show-El $UI.DetailObjectIdLabel $isRbac
    Show-El $UI.DetailObjectId $isRbac
    Show-El $UI.RbacPanel $isRbac
    Show-El $UI.AddPanel $false
    $UI.MemberFilter.Text = ''
    $UI.AdhocBox.Text = ''
    Show-El $UI.AdhocPill $false
    $UI.AdhocNote.Text = ''
    if ($isRbac) { Show-RbacDetail $Policy } else { Show-AclDetail $Policy }
    Update-DetailNote
    # Session Graph déjà ouverte : le contrôle des permissions Entra ne demande pas de connexion, on le lance.
    if ($isRbac -and $App.Graph.State -eq 'Ready' -and -not (Get-EntraCheck $Policy)) { Start-EntraCheck $Policy }
    $UI.DetailView.ScrollToTop()
    Update-MemberList
}

function Show-AclDetail($Policy) {
    $restrict = $Policy.AccessRight -eq 'RestrictAccess'
    $UI.DetailGroup.Text = "$($Policy.ScopeName)   ·   chargement…"
    $UI.AccessBadgeText.Text = $Policy.AccessRight
    $UI.AccessBadge.Background = Get-Brush $Policy.BadgeBg
    $UI.AccessBadgeText.Foreground = Get-Brush $Policy.BadgeFg
    $UI.DeletePolicyBtn.Content = 'Supprimer la politique…'
    $hasRbac = @($App.Policies | Where-Object { $_.Kind -eq 'RBAC' -and $_.AppId -eq $Policy.AppId }).Count -gt 0
    Show-El $UI.MigrateBtn ($restrict -and -not $hasRbac)
    Show-El $UI.RbacScopeLabel $false
    Show-El $UI.RbacScopePicker $false
    $UI.DelayNote.Text = "Après une modification, comptez jusqu'à 1 heure avant qu'elle s'applique aux appels Microsoft Graph, même si le test indique déjà le bon résultat."
    if ($restrict) {
        $UI.AccessSentence.Text = "L'application n'accède qu'aux boîtes membres du groupe ci-dessous."
        $UI.MembersHeading.Text = "Boîtes accessibles à l'application"
        $UI.AddSubtitle.Text = "Les boîtes cochées deviendront accessibles à l'application."
    }
    else {
        $UI.AccessSentence.Text = "L'application accède à toutes les boîtes du tenant, sauf celles membres du groupe ci-dessous."
        $UI.MembersHeading.Text = "Boîtes exclues (inaccessibles à l'application)"
        $UI.AddSubtitle.Text = "Les boîtes cochées seront exclues : l'application n'y aura plus accès."
    }
}

function Show-RbacDetail($Policy) {
    $roles = @($Policy.Roles)
    $UI.AccessBadgeText.Text = 'RBAC for Applications'
    $UI.AccessBadge.Background = Get-Brush '#E6EAEE'
    $UI.AccessBadgeText.Foreground = Get-Brush '#1F2A37'
    $UI.AccessSentence.Text = "Les rôles Exchange ci-dessous donnent accès aux boîtes de leur portée, et à elles seules."
    $UI.DeletePolicyBtn.Content = 'Supprimer la configuration RBAC…'
    Show-El $UI.MigrateBtn $false
    $UI.DelayNote.Text = "Les droits RBAC sont mis en cache : comptez de 30 minutes à 2 heures avant qu'une modification s'applique aux appels Graph et EWS. Le test, lui, lit la configuration à jour."
    $UI.MembersHeading.Text = "Boîtes accessibles à l'application"
    $UI.AddSubtitle.Text = "Les boîtes cochées entreront dans la portée des rôles de l'application."
    $UI.RbacRoles.ItemsSource = [object[]]$roles
    Show-El $UI.RbacRoles ($roles.Count -gt 0)
    Show-El $UI.RbacRolesEmpty ($roles.Count -eq 0)
    $UI.RbacRoleCount.Text = if ($roles.Count) { "$($roles.Count)" } else { '' }

    # Une ligne par groupe de portée : c'est la liste des boîtes que l'on peut gérer.
    $targets = @($roles | Where-Object { $_.GroupId } | Group-Object GroupId | ForEach-Object {
            $first = $_.Group[0]
            $names = @($_.Group | ForEach-Object { $_.ShortRole }) -join ', '
            [pscustomobject]@{ GroupId = $first.GroupId; GroupName = $first.GroupName; ScopeKind = $first.ScopeKind; ScopeName = $first.ScopeName; Label = "$($first.GroupName)   ·   $names" }
        })
    $App.RbacTarget = if ($targets.Count) { $targets[0] } else { $null }
    $App.PickerSuppress = $true
    $UI.RbacScopePicker.ItemsSource = [object[]]$targets
    if ($targets.Count) { $UI.RbacScopePicker.SelectedIndex = 0 }
    $App.PickerSuppress = $false
    Show-El $UI.RbacScopeLabel ($targets.Count -gt 1)
    Show-El $UI.RbacScopePicker ($targets.Count -gt 1)
    $UI.DetailGroup.Text = if ($App.RbacTarget) { "$($App.RbacTarget.GroupName)   ·   chargement…" } else { '—' }
    Update-RbacAddRow
}

function Add-NoteRun([string]$Text, [bool]$Bold = $false) {
    $run = New-Object System.Windows.Documents.Run $Text
    if ($Bold) { $run.FontWeight = [System.Windows.FontWeights]::SemiBold }
    $UI.DetailNoteText.Inlines.Add($run)
}

# Encadré du détail : permissions accordées dans Entra ID (RBAC s'y ajoute), et état d'une migration ACL → RBAC.
function Set-NoteTone([string]$Tone) {
    $colors = switch ($Tone) {
        'ok' { @('#E7F4EC', '#14532D') }
        'danger' { @('#FDECEA', '#7A1A12') }
        default { @('#FFF3D6', '#3D2A00') }
    }
    $UI.DetailNoteBox.Background = Get-Brush $colors[0]
    $UI.DetailNoteText.Foreground = Get-Brush $colors[1]
}

function Add-NoteBreak { $UI.DetailNoteText.Inlines.Add((New-Object System.Windows.Documents.LineBreak)) }

function Set-NoteButton([string]$Action, [string]$Text, [bool]$Enabled = $true) {
    $UI.EntraCheckBtn.Tag = $Action
    Show-El $UI.EntraCheckBtn ([bool]$Action)
    if ($Action) {
        $UI.EntraCheckBtn.Content = $Text
        $UI.EntraCheckBtn.IsEnabled = $Enabled
    }
    $UI.EntraCheckBtn.ToolTip = if ($Action -eq 'check') {
        "Lit dans Entra ID les permissions « Application » accordées à l'application (Microsoft Graph, lecture seule, Application.Read.All). Une fenêtre de connexion Microsoft peut s'ouvrir la première fois."
    }
}

function Get-EntraCheck($Policy) {
    if ($Policy.Kind -ne 'RBAC' -or -not $Policy.ObjectId) { return $null }
    $App.EntraChecks[$Policy.ObjectId.ToLowerInvariant()]
}

function Format-PermissionList($Permissions) {
    $groups = @($Permissions | Group-Object Resource | ForEach-Object { "$(@($_.Group | ForEach-Object { $_.Value }) -join ', ') ($($_.Name))" })
    $groups -join ' ; '
}

function Write-RbacEntraNote($Policy, $Acl) {
    $check = Get-EntraCheck $Policy
    $graphConnecting = $App.Graph.State -eq 'Connecting'
    $tenant = if ($App.Session.Tenant) { "du tenant $($App.Session.Tenant)" } else { 'du tenant' }
    $result = if ($check) { $check.Result }
    $aclTitle = if ($Acl) { $Acl.Title }
    # Résultat : 'ok' (rien dans Entra), 'limited' (permissions limitées par une ACL), 'open' ou 'bad-id'.
    $outcome = $null

    if ($check -and $check.State -eq 'Checking') {
        Set-NoteTone 'warn'
        Add-NoteRun 'Vérification dans Entra ID… ' $true
        if ($graphConnecting) {
            Add-NoteRun "Une fenêtre de connexion Microsoft peut s'ouvrir : connectez-vous avec un compte $tenant (lecture seule)."
            if ($App.Graph.SlowHint) { Add-NoteRun " Si elle n'apparaît pas, elle est sans doute derrière une autre fenêtre : cherchez-la dans la barre des tâches." }
            Set-NoteButton 'cancel' 'Annuler'
        }
        else {
            Add-NoteRun "Lecture des permissions accordées à l'application."
            Set-NoteButton $null $null
        }
    }
    elseif ($check -and $check.State -eq 'Done' -and -not $result.Found) {
        $outcome = 'bad-id'
        Set-NoteTone 'danger'
        Add-NoteRun "ID d'objet introuvable dans Entra ID. " $true
        if ($result.IsApplicationObject) {
            Add-NoteRun "$($Policy.ObjectId) est l'ID d'objet de l'inscription d'application « $($result.DisplayName) », pas celui de l'application d'entreprise. Exchange a enregistré l'application avec cet ID : les rôles ci-dessous ne s'appliquent pas à ses appels. Supprimez cette configuration RBAC, puis recréez-la en choisissant l'application dans la liste Entra."
        }
        else {
            Add-NoteRun "Aucune application d'entreprise n'a l'ID d'objet $($Policy.ObjectId) dans ce tenant : les rôles ci-dessous ne s'appliquent à aucune application. Vérifiez l'ID dans Entra ID › Applications d'entreprise, puis recréez la configuration."
        }
        Set-NoteButton 'check' 'Revérifier'
    }
    elseif ($check -and $check.State -eq 'Done' -and $result.AppId -and $result.AppId -ne $Policy.AppId) {
        $outcome = 'bad-id'
        Set-NoteTone 'danger'
        Add-NoteRun "ID d'objet d'une autre application. " $true
        Add-NoteRun "Dans Entra ID, $($Policy.ObjectId) est l'application d'entreprise « $($result.DisplayName) » (ID d'application $($result.AppId)), pas celle enregistrée dans Exchange ($($Policy.AppId)). Recréez la configuration en choisissant l'application dans la liste Entra."
        Set-NoteButton 'check' 'Revérifier'
    }
    elseif ($check -and $check.State -eq 'Done') {
        $mailbox = @($result.Permissions | Where-Object { $_.Mailbox })
        $others = @($result.Permissions | Where-Object { -not $_.Mailbox })
        $at = $check.At.ToString('HH:mm')
        if (-not $mailbox.Count) {
            $outcome = 'ok'
            Set-NoteTone 'ok'
            Add-NoteRun 'Aucune permission de messagerie dans Entra ID. ' $true
            $extra = if ($others.Count) { ' ' + (Get-Plural $others.Count 'autre permission « Application » est accordée, sans accès aux boîtes' 'autres permissions « Application » sont accordées, sans accès aux boîtes') + ' : ' + (Format-PermissionList $others) + '.' } else { '' }
            Add-NoteRun "Seuls les rôles RBAC ci-dessous donnent accès aux boîtes (vérifié à $at).$extra Après une révocation, les jetons déjà émis restent valables jusqu'à une heure."
        }
        else {
            $list = Format-PermissionList $mailbox
            if ($Acl -and $Acl.AccessRight -eq 'RestrictAccess') {
                $outcome = 'limited'
                Set-NoteTone 'warn'
                Add-NoteRun 'Permissions Entra encore actives. ' $true
                Add-NoteRun "Accordées avec consentement administrateur : $list. La politique ACL « $aclTitle » les limite aux boîtes de son groupe. Révoquez-les dans Entra ID avant de supprimer cette politique (vérifié à $at)."
            }
            else {
                $outcome = 'open'
                Set-NoteTone 'danger'
                if ($Acl) {
                    Add-NoteRun "L'application accède encore à presque toutes les boîtes. " $true
                    Add-NoteRun "Permissions accordées avec consentement administrateur dans Entra ID : $list. La politique ACL « $aclTitle » n'en exclut que les boîtes de son groupe. "
                }
                else {
                    Add-NoteRun "L'application accède encore à toutes les boîtes du tenant. " $true
                    Add-NoteRun "Permissions accordées avec consentement administrateur dans Entra ID : $list. Elles s'ajoutent aux rôles RBAC. "
                }
                Add-NoteRun "Révoquez le consentement administrateur de ces permissions (Entra ID › Inscriptions d'applications › votre application › Autorisations de l'API), puis revérifiez (vérifié à $at)."
            }
        }
        Set-NoteButton 'check' 'Revérifier'
    }
    elseif ($check -and $check.State -eq 'Error' -and $result.Kind -eq 'ModuleMissing') {
        Set-NoteTone 'warn'
        Add-NoteRun 'Vérification impossible. ' $true
        Add-NoteRun "Le module PowerShell Microsoft.Graph.Authentication n'est pas installé. Il sera installé pour votre compte Windows uniquement (Install-Module -Scope CurrentUser)."
        if ($App.Entra.State -eq 'Installing') { Set-NoteButton 'install' 'Installation du module…' $false }
        elseif ($App.Entra.InstallError) {
            Add-NoteBreak
            Add-NoteRun $App.Entra.InstallError
            Set-NoteButton 'install' "Réessayer l'installation"
        }
        else { Set-NoteButton 'install' 'Installer le module' }
    }
    elseif ($check -and $check.State -eq 'Error' -and $result.Kind -ne 'Cancelled') {
        Set-NoteTone 'warn'
        Add-NoteRun 'Vérification impossible. ' $true
        Add-NoteRun "$($result.Error)"
        Set-NoteButton 'check' 'Réessayer'
    }
    else {
        Set-NoteTone 'warn'
        if ($check) { Add-NoteRun 'Vérification annulée. ' }
        Add-NoteRun 'À vérifier dans Entra ID. ' $true
        Add-NoteRun "Les rôles RBAC s'ajoutent aux permissions Entra : tant que l'application garde une permission de messagerie « Application » (Mail.*, Calendars.*, full_access_as_app…) avec consentement administrateur, elle accède à toutes les boîtes. Le test ci-dessous ne vérifie que RBAC."
        Set-NoteButton 'check' 'Vérifier dans Entra ID'
    }

    if ($Acl -and $outcome -ne 'limited') {
        Add-NoteBreak
        Add-NoteRun 'Migration en cours. ' $true
        if ($outcome -eq 'ok') { Add-NoteRun "La politique ACL « $aclTitle » ne limite plus rien : vous pouvez la supprimer." }
        else { Add-NoteRun "La politique ACL « $aclTitle » existe encore ; elle ne limite que les permissions Entra. Supprimez-la une fois ces permissions révoquées." }
    }
}

function Update-DetailNote {
    $policy = $App.Selected
    $UI.DetailNoteText.Inlines.Clear()
    Set-NoteButton $null $null
    $show = $false
    $acl = $null
    if ($policy.Kind -eq 'RBAC') {
        $acl = @($App.Policies | Where-Object { $_.Kind -eq 'ACL' -and $_.AppId -eq $policy.AppId }) | Select-Object -First 1
        Write-RbacEntraNote $policy $acl
        $show = $true
    }
    elseif ($policy.Kind -eq 'ACL') {
        $rbac = @($App.Policies | Where-Object { $_.Kind -eq 'RBAC' -and $_.AppId -eq $policy.AppId }) | Select-Object -First 1
        if ($rbac) {
            Set-NoteTone 'warn'
            $check = Get-EntraCheck $rbac
            $clean = $check -and $check.State -eq 'Done' -and $check.Result.Found -and -not @($check.Result.Permissions | Where-Object { $_.Mailbox }).Count
            if ($clean) { Set-NoteTone 'ok' }
            Add-NoteRun 'Migration en cours. ' $true
            if ($clean) {
                Add-NoteRun "Cette application a aussi une configuration RBAC (« $($rbac.Title) »), et elle n'a plus de permission de messagerie dans Entra ID (vérifié à $($check.At.ToString('HH:mm'))) : cette politique ne limite plus rien, vous pouvez la supprimer."
            }
            else {
                Add-NoteRun "Cette application a aussi une configuration RBAC (« $($rbac.Title) »). Cette politique ne restreint que les permissions accordées dans Entra, pas les rôles RBAC. Étapes restantes : retirer la permission Mail.* « Application » dans Entra, puis supprimer cette politique."
            }
            $show = $true
        }
    }
    Show-El $UI.DetailNoteBox $show
    # Hauteur minimale du détail : la liste des boîtes garde au moins quelques lignes visibles.
    $UI.DetailBody.MinHeight = if ($policy.Kind -eq 'RBAC') { 760 + 40 * [int][bool]$acl } elseif ($show) { 620 } else { 560 }
}

function Start-EntraCheck($Policy) {
    if ($Policy.Kind -ne 'RBAC' -or -not $Policy.ObjectId) { return }
    $key = $Policy.ObjectId.ToLowerInvariant()
    $current = $App.EntraChecks[$key]
    if ($current -and $current.State -eq 'Checking') { return }
    $entry = @{ State = 'Checking'; Result = $null; At = $null; RequestId = $null; Title = $Policy.Title }
    $App.EntraChecks[$key] = $entry
    Update-DetailNote
    $entry.RequestId = Invoke-Graph -Action 'Permissions' -Arguments @{ ObjectId = $Policy.ObjectId } -Context @{ Key = $key } `
        -OnDone { param($r, $c) Complete-EntraCheck $r $c } `
        -Command "Invoke-MgGraphRequest -Method GET -Uri `"v1.0/servicePrincipals/$($Policy.ObjectId)/appRoleAssignments`""
    if ($App.Selected -eq $Policy) { Update-DetailNote }
}

function Complete-EntraCheck($Result, $Context) {
    $entry = $App.EntraChecks[$Context.Key]
    if (-not $entry) { return }
    $entry.RequestId = $null
    $entry.Result = $Result
    $entry.At = Get-Date
    $entry.State = if ($Result.Ok) { 'Done' } else { 'Error' }
    if (-not $Result.Ok -and $Result.Kind -eq 'ModuleMissing' -and $App.Entra.State -ne 'Loaded') { $App.Entra.State = 'ModuleMissing' }
    if ($Result.Ok) {
        if (-not $Result.Found) { Write-Log "⚠ « $($entry.Title) » : ID d'objet introuvable parmi les applications d'entreprise d'Entra ID." 'warn' }
        else {
            $mailbox = @($Result.Permissions | Where-Object { $_.Mailbox })
            if ($mailbox.Count) { Write-Log "⚠ « $($entry.Title) » : permissions de messagerie encore accordées dans Entra ID : $(Format-PermissionList $mailbox)." 'warn' }
            else { Write-Log "✓ « $($entry.Title) » : aucune permission de messagerie accordée dans Entra ID." }
        }
    }
    $selected = $App.Selected
    if ($selected.ObjectId -and $selected.ObjectId.ToLowerInvariant() -eq $Context.Key) { Update-DetailNote }
}

function Stop-EntraCheck($Policy) {
    $key = $Policy.ObjectId.ToLowerInvariant()
    $entry = $App.EntraChecks[$key]
    if (-not $entry) { return }
    $App.EntraChecks.Remove($key)
    Write-Log 'Vérification des permissions Entra annulée.'
    Stop-GraphRequest $entry.RequestId
    Update-DetailNote
}

function Get-RbacAddScope {
    $target = $App.RbacTarget
    if ($target) { return [pscustomobject]@{ Kind = $target.ScopeKind; Name = $target.ScopeName } }
    $role = @($App.Selected.Roles | Where-Object { $_.ScopeKind -ne 'Org' -and $_.ScopeName }) | Select-Object -First 1
    if ($role) { [pscustomobject]@{ Kind = $role.ScopeKind; Name = $role.ScopeName } }
}

function Update-RbacAddRow {
    $scope = Get-RbacAddScope
    Show-El $UI.RbacAddRow ([bool]$scope)
    if (-not $scope) { return }
    $taken = @($App.Selected.Roles | Where-Object { $_.ScopeName -eq $scope.Name } | ForEach-Object { $_.Role })
    $UI.RbacRoleCombo.ItemsSource = [object[]]@($RbacRoleCatalog | Where-Object { $taken -notcontains $_.Role })
    $UI.RbacRoleCombo.SelectedIndex = -1
    $UI.RbacAddRoleNote.Text = "sur la portée $($scope.Name)"
    $UI.RbacAddRoleNote.ToolTip = $UI.RbacAddRoleNote.Text
    Update-RbacAddButton
}

function Update-RbacAddButton {
    $chosen = [bool]$UI.RbacRoleCombo.SelectedItem
    $UI.RbacAddRoleBtn.IsEnabled = $chosen
    $UI.RbacAddRoleBtn.ToolTip = if ($chosen) { $null } else { 'Choisissez un rôle dans la liste.' }
}

function Start-AddRbacRole {
    $choice = $UI.RbacRoleCombo.SelectedItem
    $scope = Get-RbacAddScope
    $item = $App.Selected
    if (-not $choice -or -not $scope -or -not $item) { return }
    $UI.RbacAddRoleBtn.IsEnabled = $false
    $UI.RbacAddRoleBtn.Content = 'Ajout…'
    Invoke-Backend -Name 'Add-RbacRole' -Arguments @{ App = $item.ObjectId; Role = $choice.Role; ScopeKind = $scope.Kind; ScopeName = $scope.Name } `
        -Context @{ Identity = $item.Identity; Short = $choice.Short; Scope = $scope.Name } -Busy "Attribution du rôle $($choice.Short)…" -OnDone {
        param($r, $ctx)
        $UI.RbacAddRoleBtn.Content = 'Ajouter'
        if (-not $r.Ok) {
            Set-Status "Le rôle $($ctx.Short) n'a pas été attribué : $($r.Error)" 'error'
            Update-RbacAddButton
            return
        }
        Set-Status "Rôle $($ctx.Short) attribué sur la portée $($ctx.Scope). Effet sur Graph et EWS sous 30 min à 2 h." 'success'
        Update-PolicyList -SelectIdentity $ctx.Identity
    }
}

function Start-RemoveRbacRole($Role) {
    $item = $App.Selected
    if (-not $Role -or -not $item) { return }
    $others = @($item.Roles).Count - 1
    $body = "L'application perdra la permission $($Role.ShortRole) sur les boîtes de cette portée (effet sous 30 min à 2 h)."
    $body += if ($others -gt 0) { " Ses $others autre(s) rôle(s) ne changent pas." } else { " C'était son seul rôle : RBAC ne lui donnera plus accès à aucune boîte." }
    $body += " Le groupe et la portée de gestion sont conservés."
    Show-Confirm -Title "Retirer le rôle $($Role.ShortRole) à « $($item.Title) » ?" -Body $body -Items @($Role.ScopeText) -OkText 'Retirer le rôle' `
        -Context @{ Name = $Role.Name; Short = $Role.ShortRole; Identity = $item.Identity; Title = $item.Title } -OnConfirm {
        param($ctx)
        Invoke-Backend -Name 'Remove-RbacRole' -Arguments @{ Name = $ctx.Name } -Context $ctx -Busy "Retrait du rôle $($ctx.Short)…" -OnDone {
            param($r, $ctx)
            if (-not $r.Ok) { Set-Status "Le rôle n'a pas été retiré : $($r.Error)" 'error'; return }
            Set-Status "Rôle $($ctx.Short) retiré à « $($ctx.Title) »." 'success'
            Update-PolicyList -SelectIdentity $ctx.Identity
        }
    }
}

function Start-DeleteRbac {
    $item = $App.Selected
    if (-not $item) { return }
    $roles = @($item.Roles)
    $body = "Les rôles ci-dessous et l'enregistrement de l'application dans Exchange (New-ServicePrincipal) seront supprimés ; effet sous 30 min à 2 h. " +
    "Si sa permission Mail.* a été retirée dans Entra, l'application n'aura plus accès à aucune boîte ; sinon, elle garde l'accès donné par Entra. " +
    "Le groupe et les portées de gestion sont conservés."
    $items = if ($roles.Count) { @($roles | ForEach-Object { "$($_.ShortRole)   ·   $($_.ScopeText)" }) } else { @('(aucun rôle)') }
    Show-Confirm -Title "Supprimer la configuration RBAC de « $($item.Title) » ?" -Body $body -Items $items -TypeToConfirm 'SUPPRIMER' `
        -OkText 'Supprimer la configuration' -Context $item -OnConfirm {
        param($ctx)
        $names = [string[]]@($ctx.Roles | ForEach-Object { $_.Name })
        Invoke-Backend -Name 'Remove-RbacApp' -Arguments @{ Identity = $ctx.SpIdentity; Assignments = $names } -Context $ctx -Busy 'Suppression de la configuration RBAC…' -OnDone {
            param($r, $ctx)
            if (-not $r.Ok) {
                Set-Status "La configuration RBAC n'a pas été entièrement supprimée : $($r.Error)" 'error'
                Update-PolicyList -SelectIdentity $ctx.Identity
                return
            }
            $App.Selected = $null
            Set-RightPane 'none'
            Set-Status "Configuration RBAC de « $($ctx.Title) » supprimée. Le groupe et les portées sont conservés." 'success'
            Update-PolicyList
        }
    }
}

function Start-MigrateToRbac {
    $policy = $App.Selected
    if (-not $policy -or $policy.Kind -ne 'ACL') { return }
    $group = if ($App.Scope) { $App.Scope.PrimarySmtpAddress } else { $policy.ScopeName }
    Open-PolicyForm -Prefill @{ AppId = $policy.AppId; Name = $policy.Description; Group = $group; GroupName = $policy.ScopeName; From = $policy.Title }
}

function Start-DeletePolicy {
    $policy = $App.Selected
    if (-not $policy) { return }
    if ($policy.Kind -eq 'RBAC') { Start-DeleteRbac; return }
    $others = @($App.Policies | Where-Object { $_.Kind -eq 'ACL' -and $_.AppId -eq $policy.AppId -and $_.Identity -ne $policy.Identity })
    $hasRbac = @($App.Policies | Where-Object { $_.Kind -eq 'RBAC' -and $_.AppId -eq $policy.AppId }).Count -gt 0
    if ($policy.AccessRight -eq 'RestrictAccess') {
        if ($others.Count) {
            $body = "L'application perdra l'accès aux boîtes de ce groupe, sauf celles couvertes par ses $($others.Count) autre(s) politique(s)."
        }
        elseif ($hasRbac) {
            $rbac = @($App.Policies | Where-Object { $_.Kind -eq 'RBAC' -and $_.AppId -eq $policy.AppId }) | Select-Object -First 1
            $check = Get-EntraCheck $rbac
            $verdict = $null
            if ($check -and $check.State -eq 'Done' -and $check.Result.Found) {
                $mailbox = @($check.Result.Permissions | Where-Object { $_.Mailbox })
                $verdict = if ($mailbox.Count) { 'open' } else { 'clean' }
            }
            if ($verdict -eq 'clean') {
                $body = "Entra ID n'accorde plus aucune permission de messagerie à l'application (vérifié à $($check.At.ToString('HH:mm'))) : seuls ses rôles RBAC comptent. Supprimer la politique termine la migration."
            }
            elseif ($verdict -eq 'open') {
                $body = "Attention : Entra ID accorde encore à l'application $(Format-PermissionList $mailbox) (vérifié à $($check.At.ToString('HH:mm'))). Sans cette politique, elle pourra de nouveau accéder à TOUTES les boîtes du tenant. Révoquez d'abord ces permissions, puis revérifiez dans la configuration RBAC."
            }
            else {
                $body = "Si l'application a encore une permission Mail.* « Application » dans Entra, elle pourra de nouveau accéder à TOUTES les boîtes du tenant. Si cette permission a été retirée, seuls ses rôles RBAC comptent : supprimer la politique termine la migration. Le bouton « Vérifier dans Entra ID » de la configuration RBAC le contrôle."
            }
        }
        else {
            $body = "Sans cette politique, l'application pourra de nouveau accéder à TOUTES les boîtes aux lettres du tenant, dans la limite de ses permissions Microsoft Graph."
        }
    }
    else {
        $body = "Les boîtes du groupe ne seront plus exclues : l'application pourra y accéder."
    }
    $body += " Le groupe « $($policy.ScopeName) » et ses membres sont conservés."
    Show-Confirm -Title "Supprimer la politique « $($policy.Title) » ?" -Body $body -TypeToConfirm 'SUPPRIMER' `
        -OkText 'Supprimer la politique' -Context $policy -OnConfirm {
        param($ctx)
        Invoke-Backend -Name 'Remove-AclPolicy' -Arguments @{ Identity = $ctx.Identity } -Context $ctx -Busy "Suppression de la politique…" -OnDone {
            param($r, $ctx)
            if (-not $r.Ok) {
                Set-Status "La politique n'a pas été supprimée : $($r.Error)" 'error'
                return
            }
            $App.Selected = $null
            Set-RightPane 'none'
            Set-Status "Politique « $($ctx.Title) » supprimée. Le groupe $($ctx.ScopeName) est conservé." 'success'
            Update-PolicyList
        }
    }
}
#endregion

#region ---------- Boîtes du groupe ----------
function New-MemberRow($Mailbox) {
    [pscustomobject]@{
        Name                 = [string]$Mailbox.Name
        PrimarySmtpAddress   = [string]$Mailbox.PrimarySmtpAddress
        RecipientTypeDetails = [string]$Mailbox.RecipientTypeDetails
        TypeLabel            = Get-TypeLabel $Mailbox.RecipientTypeDetails
        AccessState          = 'None'
        AccessLabel          = '—'
        AccessTip            = 'Pas encore testé'
    }
}

function Set-MembersState([string]$State) {
    Show-El $UI.MembersSkeleton ($State -eq 'loading')
    Show-El $UI.MembersError ($State -eq 'error')
    if ($State -ne 'ready') {
        Show-El $UI.MembersGrid ($State -eq 'loading')
        Show-El $UI.MembersEmpty $false
        $UI.MembersGrid.ItemsSource = $null
        $UI.MemberCount.Text = ''
    }
    Update-MemberButtons
}

function Update-MemberList {
    $policy = $App.Selected
    if (-not $policy) { return }
    $App.Scope = $null
    if ($policy.Kind -eq 'RBAC') {
        $target = $App.RbacTarget
        if (-not $target) { Show-NoGroupScope; return }
        $arguments = @{ ScopeIdentity = $target.GroupId; ScopeName = $target.GroupName }
        $label = $target.GroupName
    }
    else {
        $arguments = @{ ScopeIdentityRaw = $policy.ScopeIdentityRaw; ScopeIdentity = $policy.ScopeIdentity; ScopeName = $policy.ScopeName }
        $label = $policy.ScopeName
    }
    Set-MembersState 'loading'
    $context = @{ Identity = $policy.Identity; Label = $label; Target = $arguments.ScopeIdentity }
    Invoke-Backend -Name 'Get-AclScope' -Arguments $arguments -Context $context -Busy "Chargement des boîtes du groupe $label…" -OnDone {
        param($r, $ctx)
        if (-not $App.Selected -or $App.Selected.Identity -ne $ctx.Identity) { return }
        if ($App.Selected.Kind -eq 'RBAC' -and (-not $App.RbacTarget -or $App.RbacTarget.GroupId -ne $ctx.Target)) { return }
        if (-not $r.Ok) {
            $UI.MembersErrorText.Text = $r.Error
            $UI.DetailGroup.Text = $ctx.Label
            Set-MembersState 'error'
            return
        }
        $App.Scope = $r.Data.Group
        $UI.DetailGroup.Text = "$($r.Data.Group.Name)   ·   $($r.Data.Group.PrimarySmtpAddress)"
        $App.Members = @(@($r.Data.Members) | Where-Object { $_ } | ForEach-Object { New-MemberRow $_ } | Sort-Object Name)
        Set-MembersState 'ready'
        Show-Members
        if ($App.OpenAddAfterLoad) {
            $App.OpenAddAfterLoad = $false
            Open-AddPanel
        }
    }
}

# Portée RBAC qui n'est pas un simple groupe : pas de liste de boîtes à gérer ici.
function Show-NoGroupScope {
    Set-MembersState 'blank'
    $roles = @($App.Selected.Roles)
    if (-not $roles.Count) {
        $UI.MembersEmptyTitle.Text = 'Aucun rôle attribué'
        $UI.MembersEmptyText.Text = "Sans rôle, RBAC ne donne accès à aucune boîte. Pour attribuer un rôle limité à un groupe, utilisez « Nouvelle configuration… » avec le même ID d'application."
    }
    elseif (@($roles | Where-Object { $_.ScopeKind -ne 'Org' }).Count -eq 0) {
        $UI.MembersEmptyTitle.Text = "Rôle sur toute l'organisation"
        $UI.MembersEmptyText.Text = "Ce rôle donne accès à toutes les boîtes aux lettres du tenant : aucun groupe ne le limite. Retirez-le, puis attribuez un rôle limité à un groupe avec « Nouvelle configuration… »."
    }
    else {
        $UI.MembersEmptyTitle.Text = 'Portée sans groupe'
        $UI.MembersEmptyText.Text = "La portée de ce rôle est un filtre ou une unité administrative, pas un simple groupe : ses boîtes ne sont pas gérées ici. Vérifiez une boîte avec « Tester une autre boîte »."
    }
    $App.EmptyAction = $null
    Show-El $UI.MembersGrid $false
    Show-El $UI.MembersEmpty $true
    Update-EmptyAction
    Update-MemberButtons
}

function Show-Members {
    $filter = $UI.MemberFilter.Text.Trim()
    $all = @($App.Members)
    if ($filter) {
        $pattern = '*' + [System.Management.Automation.WildcardPattern]::Escape($filter) + '*'
        $rows = @($all | Where-Object { $_.Name -like $pattern -or $_.PrimarySmtpAddress -like $pattern })
        $UI.MemberCount.Text = "$($rows.Count) sur $($all.Count)"
    }
    else {
        $rows = $all
        $UI.MemberCount.Text = "$($all.Count)"
    }
    $UI.MembersGrid.ItemsSource = [object[]]$rows
    $restrict = $App.Selected.AccessRight -eq 'RestrictAccess'
    if ($all.Count -eq 0) {
        $UI.MembersEmptyTitle.Text = 'Aucune boîte dans ce groupe'
        $UI.MembersEmptyText.Text = if ($restrict) {
            "L'application n'a donc accès à aucune boîte aux lettres. Ajoutez celles qu'elle doit pouvoir utiliser."
        }
        else {
            "Aucune boîte n'est exclue : l'application accède à toutes les boîtes du tenant."
        }
        $UI.MembersEmptyBtn.Content = 'Ajouter des boîtes…'
        $App.EmptyAction = 'add'
        Show-El $UI.MembersGrid $false
        Show-El $UI.MembersEmpty $true
    }
    elseif ($rows.Count -eq 0) {
        $UI.MembersEmptyTitle.Text = "Aucune boîte ne correspond à « $filter »"
        $UI.MembersEmptyText.Text = 'Le filtre porte sur le nom et l''adresse.'
        $UI.MembersEmptyBtn.Content = 'Effacer le filtre'
        $App.EmptyAction = 'clear'
        Show-El $UI.MembersGrid $false
        Show-El $UI.MembersEmpty $true
    }
    else {
        Show-El $UI.MembersEmpty $false
        Show-El $UI.MembersGrid $true
    }
    Update-EmptyAction
    Update-MemberButtons
}

# Le bouton « Ajouter des boîtes… » de l'état vide ferait doublon quand le panneau d'ajout est déjà ouvert.
function Update-EmptyAction {
    $panelOpen = $UI.AddPanel.Visibility -eq 'Visible'
    Show-El $UI.MembersEmptyBtn ($App.EmptyAction -and -not ($App.EmptyAction -eq 'add' -and $panelOpen))
}

function Update-MemberButtons {
    $ready = [bool]$App.Scope
    $selected = $UI.MembersGrid.SelectedItems.Count
    $visible = $UI.MembersGrid.Items.Count
    $UI.RemoveBtn.IsEnabled = $ready -and $selected -gt 0
    $UI.RemoveBtn.Content = if ($selected -gt 0) { "Retirer ($selected)" } else { 'Retirer' }
    $UI.RemoveBtn.ToolTip = if ($selected -gt 0) { 'Retirer les boîtes sélectionnées du groupe (touche Suppr)' } else { 'Sélectionnez une ou plusieurs boîtes dans la liste.' }
    $UI.TestBtn.IsEnabled = $ready -and $visible -gt 0
    $UI.TestBtn.Content = if ($selected -gt 0) { "Tester la sélection ($selected)" } else { "Tester l'accès" }
    $command = if ($App.Selected.Kind -eq 'RBAC') { 'Test-ServicePrincipalAuthorization' } else { 'Test-ApplicationAccessPolicy' }
    $UI.TestBtn.ToolTip = if ($selected -gt 0) { "Tester les boîtes sélectionnées ($command)" } else { "Tester toutes les boîtes affichées ($command)" }
    $UI.AddBtn.IsEnabled = $ready
}

function Set-RowAccess($Row, $Result) {
    $time = (Get-Date).ToString('HH:mm')
    if (-not $Result) { $Row.AccessState = 'Error'; $Row.AccessLabel = 'Erreur'; $Row.AccessTip = 'Aucun résultat reçu.'; return }
    switch ($Result.State) {
        'Granted' { $Row.AccessState = 'Granted'; $Row.AccessLabel = 'Accordé'; $Row.AccessTip = "Testé à $time ($($Result.Raw))" }
        'Denied' { $Row.AccessState = 'Denied'; $Row.AccessLabel = 'Refusé'; $Row.AccessTip = "Testé à $time ($($Result.Raw))" }
        'Partial' { $Row.AccessState = 'Partial'; $Row.AccessLabel = 'Partiel'; $Row.AccessTip = "Une partie des rôles seulement, testé à $time ($($Result.Raw))" }
        'Unknown' {
            $Row.AccessState = 'Unknown'
            $Row.AccessLabel = if ("$($Result.Raw)".Length -le 14) { $Result.Raw } else { 'À vérifier' }
            $Row.AccessTip = "Résultat non reconnu, testé à $time ($($Result.Raw))"
        }
        default { $Row.AccessState = 'Error'; $Row.AccessLabel = 'Erreur'; $Row.AccessTip = $Result.Error }
    }
}

function Start-AccessTest {
    $rows = @($UI.MembersGrid.SelectedItems)
    if (-not $rows.Count) { $rows = @($UI.MembersGrid.Items) }
    if (-not $rows.Count -or -not $App.Selected) { return }
    foreach ($row in $rows) { $row.AccessState = 'Pending'; $row.AccessLabel = 'Test…'; $row.AccessTip = $null }
    $UI.MembersGrid.Items.Refresh()
    $UI.TestBtn.IsEnabled = $false
    $identities = [string[]]@($rows | ForEach-Object { $_.PrimarySmtpAddress })
    $isRbac = $App.Selected.Kind -eq 'RBAC'
    $context = @{ Policy = $App.Selected.Identity; Rows = $rows; Restrict = ($isRbac -or $App.Selected.AccessRight -eq 'RestrictAccess') }
    $name, $arguments = if ($isRbac) { 'Test-RbacAccess', @{ Identity = $App.Selected.SpIdentity; Identities = $identities } }
    else { 'Test-AclAccess', @{ AppId = $App.Selected.AppId; Identities = $identities } }
    Invoke-Backend -Name $name -Arguments $arguments -Context $context `
        -Busy ("Test de l'accès pour " + (Get-Plural $identities.Count 'boîte' 'boîtes') + '…') -OnDone {
        param($r, $ctx)
        $byIdentity = @{}
        if ($r.Ok) { foreach ($x in @($r.Data)) { if ($x) { $byIdentity[$x.Identity] = $x } } }
        foreach ($row in $ctx.Rows) {
            if ($r.Ok) { Set-RowAccess $row $byIdentity[$row.PrimarySmtpAddress] }
            else { Set-RowAccess $row ([pscustomobject]@{ State = 'Error'; Error = $r.Error }) }
        }
        if ($App.Selected -and $App.Selected.Identity -eq $ctx.Policy) {
            $UI.MembersGrid.Items.Refresh()
            Update-MemberButtons
        }
        $granted = @($ctx.Rows | Where-Object { $_.AccessState -eq 'Granted' }).Count
        $denied = @($ctx.Rows | Where-Object { $_.AccessState -eq 'Denied' }).Count
        $failed = @($ctx.Rows | Where-Object { $_.AccessState -in 'Error', 'Unknown' }).Count
        $partial = @($ctx.Rows | Where-Object { $_.AccessState -eq 'Partial' }).Count
        $expected = if ($ctx.Restrict) { 'Granted' } else { 'Denied' }
        $unexpected = @($ctx.Rows | Where-Object { $_.AccessState -in 'Granted', 'Denied', 'Partial' -and $_.AccessState -ne $expected }).Count
        $text = "Test terminé : $granted accordé(s), $denied refusé(s)"
        if ($partial) { $text += ", $partial partiel(s)" }
        if ($failed) { $text += ", $failed en erreur (survolez « Erreur » pour le détail)" }
        if ($unexpected) {
            Set-Status ($text + ". $unexpected résultat(s) inattendu(s) : une modification récente n'est peut-être pas encore appliquée.") 'warn'
        }
        elseif ($failed) { Set-Status ($text + '.') 'warn' }
        else { Set-Status ($text + '.') 'success' }
    }
}

function Start-RemoveMembers {
    $rows = @($UI.MembersGrid.SelectedItems)
    if (-not $rows.Count -or -not $App.Scope) { return }
    $policy = $App.Selected
    $label = Get-Plural $rows.Count 'boîte' 'boîtes'
    $body = if ($policy.Kind -eq 'RBAC') {
        "Ces boîtes sortiront de la portée des rôles RBAC de « $($policy.Title) » (effet sous 30 min à 2 h)."
    }
    elseif ($policy.AccessRight -eq 'RestrictAccess') {
        "L'application « $($policy.Title) » n'aura plus accès à ces boîtes aux lettres."
    }
    else {
        "Ces boîtes ne seront plus exclues : l'application « $($policy.Title) » pourra y accéder."
    }
    $body += ' Les boîtes elles-mêmes ne sont pas modifiées.'
    $sharedWith = @(Get-GroupUsers $App.Scope.Name $policy.Identity)
    if ($sharedWith.Count) { $body += " Ce groupe sert aussi à : $($sharedWith -join ', ')." }
    Show-Confirm -Title "Retirer $label du groupe $($App.Scope.Name) ?" -Body $body -Items @($rows | ForEach-Object { $_.PrimarySmtpAddress }) `
        -OkText "Retirer $label" -Context @{ Rows = $rows; Policy = $policy.Identity; Group = $App.Scope.PrimarySmtpAddress; GroupName = $App.Scope.Name } -OnConfirm {
        param($ctx)
        $addresses = [string[]]@($ctx.Rows | ForEach-Object { $_.PrimarySmtpAddress })
        Invoke-Backend -Name 'Remove-AclMembers' -Arguments @{ Group = $ctx.Group; Members = $addresses } -Context $ctx `
            -Busy ('Retrait de ' + (Get-Plural $addresses.Count 'boîte' 'boîtes') + '…') -OnDone {
            param($r, $ctx)
            if (-not $r.Ok) { Set-Status "Le retrait a échoué : $($r.Error)" 'error'; return }
            $done = @(@($r.Data) | Where-Object { $_ -and $_.Ok } | ForEach-Object { $_.Address })
            $failed = @(@($r.Data) | Where-Object { $_ -and -not $_.Ok })
            if ($App.Selected -and $App.Selected.Identity -eq $ctx.Policy) {
                $App.Members = @($App.Members | Where-Object { $done -notcontains $_.PrimarySmtpAddress })
                Show-Members
            }
            if ($failed.Count) {
                foreach ($f in $failed) { Write-Log "✕ $($f.Address) : $($f.Note)" 'err' }
                Set-Status ("$($done.Count) retirée(s), $($failed.Count) échec(s) : $($failed[0].Address) — $($failed[0].Note)") 'error'
            }
            else {
                Set-Status ((Get-Plural $done.Count 'boîte retirée' 'boîtes retirées') + " du groupe $($ctx.GroupName).") 'success'
            }
        }
    }
}

function Start-AdhocTest {
    $address = $UI.AdhocBox.Text.Trim()
    if (-not $App.Selected) { return }
    if (-not $address) {
        Show-El $UI.AdhocPill $false
        $UI.AdhocNote.Text = 'Saisissez une adresse e-mail ou le nom d''une boîte.'
        $UI.AdhocNote.Foreground = Get-Brush '#B42318'
        return
    }
    Show-El $UI.AdhocPill $false
    $UI.AdhocNote.Foreground = Get-Brush '#5A6573'
    $UI.AdhocNote.Text = 'Test en cours…'
    $UI.AdhocBtn.IsEnabled = $false
    $isRbac = $App.Selected.Kind -eq 'RBAC'
    $name, $arguments = if ($isRbac) { 'Test-RbacAccess', @{ Identity = $App.Selected.SpIdentity; Identities = [string[]]@($address) } }
    else { 'Test-AclAccess', @{ AppId = $App.Selected.AppId; Identities = [string[]]@($address) } }
    Invoke-Backend -Name $name -Arguments $arguments `
        -Context @{ Policy = $App.Selected.Identity; Address = $address; Rbac = $isRbac } -Busy "Test de l'accès à $address…" -OnDone {
        param($r, $ctx)
        $UI.AdhocBtn.IsEnabled = $true
        if (-not $App.Selected -or $App.Selected.Identity -ne $ctx.Policy) { return }
        $x = if ($r.Ok) { @($r.Data)[0] } else { $null }
        $UI.AdhocNote.Foreground = Get-Brush '#5A6573'
        if (-not $x -or $x.State -eq 'Error') {
            $UI.AdhocPill.Background = Get-Brush '#FDECEA'
            $UI.AdhocPillText.Foreground = Get-Brush '#B42318'
            $UI.AdhocPillText.Text = 'Erreur'
            $UI.AdhocNote.Text = if ($x) { $x.Error } else { $r.Error }
        }
        else {
            $state = $x.State
            $UI.AdhocPill.Background = Get-Brush $(switch ($state) { 'Granted' { '#E7F4EC' } 'Denied' { '#FDECEA' } default { '#FFF3D6' } })
            $UI.AdhocPillText.Foreground = Get-Brush $(switch ($state) { 'Granted' { '#1C7A3A' } 'Denied' { '#B42318' } default { '#8A5300' } })
            $UI.AdhocPillText.Text = switch ($state) { 'Granted' { 'Accordé' } 'Denied' { 'Refusé' } 'Partial' { 'Partiel' } default { $x.Raw } }
            $isMember = @($App.Members | Where-Object { $_.PrimarySmtpAddress -eq $ctx.Address }).Count -gt 0
            $note = if ($isMember) { "$($ctx.Address) est membre du groupe." } else { "Résultat pour $($ctx.Address)." }
            if ($ctx.Rbac -and $x.Raw) { $note += " Détail : $($x.Raw)." }
            $UI.AdhocNote.Text = $note
        }
        Show-El $UI.AdhocPill $true
    }
}
#endregion

#region ---------- Ajout de boîtes ----------
function Open-AddPanel {
    if (-not $App.Scope) { return }
    Show-El $UI.AddPanel $true
    Update-EmptyAction
    [void]$UI.AddSearchBox.Focus()
    Start-MailboxSearch
}

function Get-SearchKind {
    if ($UI.KindUser.IsChecked) { 'User' } elseif ($UI.KindAll.IsChecked) { 'All' } else { 'Shared' }
}

function Start-MailboxSearch {
    if ($UI.AddPanel.Visibility -ne 'Visible') { return }
    $query = $UI.AddSearchBox.Text.Trim()
    $kind = Get-SearchKind
    $App.SearchSeq++
    Show-El $UI.AddLoading $true
    Show-El $UI.AddResults $false
    Show-El $UI.AddEmpty $false
    Show-El $UI.AddError $false
    Show-El $UI.AddNote $false
    $UI.AddResults.ItemsSource = $null
    Update-AddSelection
    Invoke-Backend -Name 'Find-AclMailboxes' -Arguments @{ Query = $query; Kind = $kind } -Context @{ Seq = $App.SearchSeq; Query = $query; Kind = $kind } `
        -Busy 'Recherche des boîtes aux lettres…' -OnDone {
        param($r, $ctx)
        if ($ctx.Seq -ne $App.SearchSeq) { return }
        Show-El $UI.AddLoading $false
        if (-not $r.Ok) {
            $UI.AddErrorText.Text = "La recherche a échoué : $($r.Error)"
            Show-El $UI.AddError $true
            return
        }
        $memberAddresses = @($App.Members | ForEach-Object { $_.PrimarySmtpAddress })
        $items = @(@($r.Data.Items) | Where-Object { $_ } | ForEach-Object {
                $isMember = $memberAddresses -contains $_.PrimarySmtpAddress
                [pscustomobject]@{
                    Name                 = $_.Name
                    PrimarySmtpAddress   = $_.PrimarySmtpAddress
                    RecipientTypeDetails = $_.RecipientTypeDetails
                    TypeLabel            = Get-TypeLabel $_.RecipientTypeDetails
                    IsMember             = $isMember
                    MemberNote           = if ($isMember) { '  ·  déjà dans le groupe' } else { '' }
                }
            })
        $kindLabel = switch ($ctx.Kind) { 'Shared' { 'partagée' } 'User' { 'utilisateur' } default { '' } }
        if (-not $items.Count) {
            $UI.AddEmpty.Text = if ($ctx.Query) { "Aucune boîte $kindLabel ne correspond à « $($ctx.Query) ». Vérifiez l'orthographe ou changez de type." }
            else { "Aucune boîte $kindLabel dans ce tenant." }
            Show-El $UI.AddEmpty $true
        }
        else {
            $UI.AddResults.ItemsSource = [object[]]$items
            Show-El $UI.AddResults $true
        }
        if ($r.Data.Truncated) {
            $UI.AddNote.Text = 'Seuls les 200 premiers résultats sont affichés : précisez la recherche.'
            Show-El $UI.AddNote $true
        }
        Update-AddSelection
    }
}

function Update-AddSelection {
    $count = $UI.AddResults.SelectedItems.Count
    $UI.AddConfirmBtn.IsEnabled = $count -gt 0
    $UI.AddConfirmBtn.Content = if ($count -gt 0) { 'Ajouter ' + (Get-Plural $count 'boîte' 'boîtes') } else { 'Ajouter' }
    $UI.AddConfirmBtn.ToolTip = if ($count -gt 0) { $null } else { 'Cochez au moins une boîte dans la liste.' }
    $UI.AddSelText.Text = if ($count -gt 0) { Get-Plural $count 'boîte sélectionnée' 'boîtes sélectionnées' } else { 'Cochez les boîtes à ajouter.' }
}

function Start-AddMembers {
    $items = @($UI.AddResults.SelectedItems)
    if (-not $items.Count -or -not $App.Scope) { return }
    $UI.AddConfirmBtn.IsEnabled = $false
    $UI.AddConfirmBtn.Content = 'Ajout…'
    $addresses = [string[]]@($items | ForEach-Object { $_.PrimarySmtpAddress })
    Invoke-Backend -Name 'Add-AclMembers' -Arguments @{ Group = $App.Scope.PrimarySmtpAddress; Members = $addresses } `
        -Context @{ Policy = $App.Selected.Identity; Items = $items; GroupName = $App.Scope.Name } `
        -Busy ('Ajout de ' + (Get-Plural $addresses.Count 'boîte' 'boîtes') + " au groupe $($App.Scope.Name)…") -OnDone {
        param($r, $ctx)
        if (-not $r.Ok) {
            Set-Status "L'ajout a échoué : $($r.Error)" 'error'
            Update-AddSelection
            return
        }
        $done = @(@($r.Data) | Where-Object { $_ -and $_.Ok } | ForEach-Object { $_.Address })
        $failed = @(@($r.Data) | Where-Object { $_ -and -not $_.Ok })
        if ($App.Selected -and $App.Selected.Identity -eq $ctx.Policy) {
            $existing = @($App.Members | ForEach-Object { $_.PrimarySmtpAddress })
            $members = [System.Collections.ArrayList]@($App.Members)
            foreach ($item in $ctx.Items) {
                if ($done -contains $item.PrimarySmtpAddress) {
                    $item.IsMember = $true
                    $item.MemberNote = '  ·  déjà dans le groupe'
                    if ($existing -notcontains $item.PrimarySmtpAddress) { [void]$members.Add((New-MemberRow $item)) }
                }
            }
            $App.Members = @($members | Sort-Object Name)
            Show-Members
            $UI.AddResults.UnselectAll()
            $UI.AddResults.Items.Refresh()
        }
        if ($failed.Count) {
            foreach ($f in $failed) { Write-Log "✕ $($f.Address) : $($f.Note)" 'err' }
            Set-Status ("$($done.Count) ajoutée(s), $($failed.Count) échec(s) : $($failed[0].Address) — $($failed[0].Note)") 'error'
        }
        else {
            Set-Status ((Get-Plural $done.Count 'boîte ajoutée' 'boîtes ajoutées') + " au groupe $($ctx.GroupName). Vérifiez avec « Tester l'accès ».") 'success'
        }
        Update-AddSelection
    }
}
#endregion

#region ---------- Nouvelle politique ----------
function ConvertTo-Alias([string]$Text) {
    $normalized = $Text.Normalize([System.Text.NormalizationForm]::FormD)
    $builder = New-Object System.Text.StringBuilder
    foreach ($c in $normalized.ToCharArray()) {
        if ([System.Globalization.CharUnicodeInfo]::GetUnicodeCategory($c) -ne [System.Globalization.UnicodeCategory]::NonSpacingMark) { [void]$builder.Append($c) }
    }
    $builder.ToString() -replace '[^A-Za-z0-9]', ''
}

#region ---------- Microsoft Graph : session dans un processus séparé ----------
function New-GraphState {
    @{ Process = $null; Folder = $null; State = 'None'; Account = $null; NextId = 0; Pending = @{}; Started = $null; SlowHint = $false }
}
$App.Graph = New-GraphState

# Appelée tant que la connexion est en cours : la fenêtre de connexion pourra passer devant l'appli.
function Grant-SignInForeground {
    if ('AclShell' -as [type]) { try { [AclShell]::LetOthersTakeForeground() } catch { } }
}

function Get-GraphTenant { if ($App.Session.TenantId) { $App.Session.TenantId } else { $App.Session.Tenant } }

function Get-GraphWorkerArguments([string]$Action, [string]$Target) {
    $owner = (New-Object System.Windows.Interop.WindowInteropHelper $Window).Handle.ToInt64()
    $arguments = @('-NoProfile', '-STA', '-ExecutionPolicy', 'Bypass', '-WindowStyle', 'Hidden', '-File', "`"$ScriptPath`"",
        '-GraphWorker', '-GraphAction', $Action, '-GraphResult', "`"$Target`"", '-GraphParent', $PID, '-OwnerWindow', $owner)
    $tenant = Get-GraphTenant
    if ($tenant) { $arguments += @('-GraphTenant', $tenant) }
    if ($App.Demo) { $arguments += '-Demo' }
    $arguments
}

# Démarre le processus Graph ; la connexion (fenêtre Microsoft) a lieu au premier lancement seulement.
function Start-GraphSession {
    $graph = $App.Graph
    if ($graph.Process) { return $null }
    $folder = Join-Path ([System.IO.Path]::GetTempPath()) ('GestionAccesBoites-' + [guid]::NewGuid().ToString('N'))
    try {
        $null = New-Item -ItemType Directory -Path $folder -Force
        $graph.Process = Start-Process -FilePath (Get-Process -Id $PID).Path -ArgumentList (Get-GraphWorkerArguments 'Session' $folder) -WindowStyle Hidden -PassThru
    }
    catch {
        if (Test-Path -LiteralPath $folder) { Remove-Item -LiteralPath $folder -Recurse -Force -ErrorAction SilentlyContinue }
        return "PowerShell n'a pas pu être lancé pour Microsoft Graph : $($_.Exception.Message)"
    }
    $graph.Folder = $folder
    $graph.State = 'Connecting'
    $graph.Started = Get-Date
    $graph.SlowHint = $false
    Grant-SignInForeground
    $tenant = Get-GraphTenant
    $tenantArg = if ($tenant) { " -TenantId `"$tenant`"" } else { '' }
    Write-Log "Connect-MgGraph$tenantArg -Scopes `"Application.Read.All`" -ContextScope Process    # processus séparé, lecture seule" 'cmd'
    $null
}

# Arrête le processus Graph. Les requêtes en attente reçoivent $Reason, sauf avec -Silent.
function Stop-GraphSession([string]$Reason = 'Session Microsoft Graph arrêtée.', [string]$Kind = 'Cancelled', [switch]$Silent) {
    $graph = $App.Graph
    if (-not $graph) { return }
    if ($graph.Process) {
        try { if (-not $graph.Process.HasExited) { $graph.Process.Kill() } } catch { }
        $graph.Process = $null
    }
    if ($graph.Folder) {
        if (Test-Path -LiteralPath $graph.Folder) { Remove-Item -LiteralPath $graph.Folder -Recurse -Force -ErrorAction SilentlyContinue }
        $graph.Folder = $null
    }
    $graph.State = 'None'
    $graph.Account = $null
    $pending = @($graph.Pending.Values)
    $graph.Pending.Clear()
    if ($Silent) { return }
    foreach ($request in $pending) { Invoke-GraphCallback $request ([pscustomobject]@{ Ok = $false; Kind = $Kind; Error = $Reason }) }
}

# Dépose une requête pour le processus Graph (démarré au besoin) ; OnDone reçoit ($result, $Context).
function Invoke-Graph {
    param([string]$Action, [hashtable]$Arguments = @{}, [scriptblock]$OnDone, $Context, [string]$Command)
    $graph = $App.Graph
    $request = [pscustomobject]@{ Id = $null; Action = $Action; OnDone = $OnDone; Context = $Context; Started = Get-Date }
    if (-not $graph.Process) {
        $problem = Start-GraphSession
        if ($problem) {
            Write-Log "✕ $problem" 'err'
            Invoke-GraphCallback $request ([pscustomobject]@{ Ok = $false; Kind = 'Error'; Error = $problem })
            return $null
        }
    }
    $graph.NextId++
    $id = [string]$graph.NextId
    $request.Id = $id
    $body = @{ Action = $Action } + $Arguments
    $temp = Join-Path $graph.Folder "tmp-$id"
    [System.IO.File]::WriteAllText($temp, (ConvertTo-Json -InputObject $body -Compress), (New-Object System.Text.UTF8Encoding $false))
    Move-Item -LiteralPath $temp -Destination (Join-Path $graph.Folder "req-$id.json") -Force
    $graph.Pending[$id] = $request
    if ($Command) { Write-Log $Command 'cmd' }
    $id
}

# Abandonne une requête. Pendant la connexion, si plus rien n'attend, le processus est arrêté (la fenêtre de connexion se ferme).
function Stop-GraphRequest([string]$Id) {
    if ($Id) { $App.Graph.Pending.Remove($Id) }
    if ($App.Graph.State -eq 'Connecting' -and $App.Graph.Pending.Count -eq 0) { Stop-GraphSession -Silent }
}

function Invoke-GraphCallback($Request, $Result) {
    try { if ($Request.OnDone) { & $Request.OnDone $Result $Request.Context } }
    catch { Write-Log ("✕ Erreur interne de l'interface : " + $_.Exception.Message) 'err' }
}

function Read-GraphFile([string]$Path) {
    try { [System.IO.File]::ReadAllText($Path, [System.Text.Encoding]::UTF8) | ConvertFrom-Json } catch { $null }
}

# Appelée par la minuterie : état de la connexion, puis réponses arrivées.
function Receive-Graph {
    $graph = $App.Graph
    if (-not $graph.Process) { return }
    $exited = $graph.Process.HasExited
    if ($graph.State -eq 'Connecting') {
        $sessionFile = Join-Path $graph.Folder 'session.json'
        $session = if (Test-Path -LiteralPath $sessionFile) { Read-GraphFile $sessionFile }
        if ($session -and $session.Ok) {
            $graph.State = 'Ready'
            $graph.Account = [string]$session.Account
            Write-Log "✓ Connecté à Microsoft Graph en lecture seule ($($graph.Account))."
            Update-EntraView
            if ($App.Selected.Kind -eq 'RBAC') { Update-DetailNote }
        }
        elseif ($session) {
            Write-Log "✕ Microsoft Graph : $($session.Error)" 'err'
            Stop-GraphSession $session.Error $session.Kind
            return
        }
        elseif (-not $exited -and ((Get-Date) - $graph.Started).TotalMinutes -ge 10) {
            Stop-GraphSession "Pas de connexion à Microsoft Graph après 10 minutes." 'Error'
            return
        }
        elseif (-not $exited) {
            Grant-SignInForeground
            if (-not $graph.SlowHint -and ((Get-Date) - $graph.Started).TotalSeconds -ge 12) {
                $graph.SlowHint = $true
                Update-EntraView
                if ($App.Selected.Kind -eq 'RBAC') { Update-DetailNote }
            }
        }
    }
    foreach ($id in @($graph.Pending.Keys)) {
        $file = Join-Path $graph.Folder "res-$id.json"
        if (-not (Test-Path -LiteralPath $file)) { continue }
        $result = Read-GraphFile $file
        Remove-Item -LiteralPath $file -Force -ErrorAction SilentlyContinue
        $request = $graph.Pending[$id]
        $graph.Pending.Remove($id)
        if (-not $result) { $result = [pscustomobject]@{ Ok = $false; Kind = 'Error'; Error = 'Réponse de Microsoft Graph illisible.' } }
        if (-not $result.Ok) { Write-Log "✕ Microsoft Graph : $($result.Error)" 'err' }
        Invoke-GraphCallback $request $result
        if (-not $App.Graph.Process) { return }
    }
    if ($exited) {
        $code = try { $graph.Process.ExitCode } catch { '?' }
        $wasReady = $graph.State -eq 'Ready'
        $errorFile = Join-Path $graph.Folder 'worker-error.txt'
        $detail = if (Test-Path -LiteralPath $errorFile) { try { [System.IO.File]::ReadAllText($errorFile, [System.Text.Encoding]::UTF8).Trim() } catch { $null } }
        if ($detail) {
            Write-Log "✕ Le processus Microsoft Graph s'est arrêté sur une erreur : $detail" 'err'
            $reason = "Le processus Microsoft Graph s'est arrêté sur une erreur : $(($detail -split "`r?`n")[0]) (détail dans le journal des commandes)."
        }
        elseif ($wasReady) { $reason = 'La session Microsoft Graph est terminée. Réessayez pour vous reconnecter.' }
        else { $reason = "Le processus Microsoft Graph s'est arrêté sans répondre (code $code)." }
        if ($wasReady -and -not $detail -and -not $graph.Pending.Count) { Write-Log 'Session Microsoft Graph fermée (inactivité).' }
        Stop-GraphSession $reason 'Error'
        Update-EntraView
    }
}
#endregion

#region ---------- Applications Entra (sélecteur du formulaire) ----------
function New-EntraState {
    @{
        State = 'Idle'; Apps = @(); RequestId = $null; InstallProcess = $null; InstallResult = $null; InstallStarted = $null
        LoadedAt = $null; Error = $null; Notice = $null; Total = 0; Suppress = $false; InstallError = $null
    }
}
$App.Entra = New-EntraState
$App.EntraChecks = @{}   # contrôle des permissions Entra, par ID d'objet d'application d'entreprise

function Start-EntraLoad {
    $entra = $App.Entra
    if ($entra.RequestId -or $entra.InstallProcess) { return }
    $entra.Notice = $null
    $entra.Error = $null
    $entra.State = 'Loading'
    Update-EntraView
    $entra.RequestId = Invoke-Graph -Action 'List' -OnDone { param($r) Complete-EntraList $r } `
        -Command 'Invoke-MgGraphRequest -Method GET -Uri "v1.0/servicePrincipals?$select=id,appId,displayName,appOwnerOrganizationId,…"'
    Update-EntraView
}

function Complete-EntraList($Result) {
    $entra = $App.Entra
    $entra.RequestId = $null
    if ($Result.Ok) {
        $entra.Apps = @(@($Result.Apps) | Where-Object { $_ -and $_.AppId })
        $entra.Total = [int]$Result.Total
        $entra.LoadedAt = Get-Date
        $entra.State = 'Loaded'
        $count = Get-Plural $entra.Apps.Count "application d'entreprise chargée" "applications d'entreprise chargées"
        Write-Log "✓ $count depuis Entra ID ($($entra.Total) principaux de service lus, applications Microsoft exclues)."
        Set-Status "$count depuis Entra ID." 'success'
    }
    else {
        switch ($Result.Kind) {
            'ModuleMissing' { $entra.State = 'ModuleMissing' }
            'Cancelled' {
                $entra.State = if ($entra.LoadedAt) { 'Loaded' } else { 'Idle' }
                $entra.Notice = $Result.Error
            }
            default { $entra.State = 'Error' }
        }
        $entra.Error = $Result.Error
    }
    Update-EntraView
    if ($App.FormOpen) {
        Update-EntraChoices
        Update-ExistingPrincipal
        Update-PolicyPreview
    }
}

function Stop-EntraLoad {
    $entra = $App.Entra
    if ($entra.InstallProcess) {
        try { if (-not $entra.InstallProcess.HasExited) { $entra.InstallProcess.Kill() } } catch { }
        Clear-EntraInstall
        $entra.State = 'ModuleMissing'
        $entra.Notice = 'Installation annulée.'
        Write-Log 'Installation du module Microsoft Graph annulée.'
    }
    elseif ($entra.RequestId) {
        $id = $entra.RequestId
        $entra.RequestId = $null
        $entra.State = if ($entra.LoadedAt) { 'Loaded' } else { 'Idle' }
        $entra.Notice = 'Chargement annulé.'
        Write-Log 'Chargement des applications Entra annulé.'
        Stop-GraphRequest $id
    }
    Update-EntraView
    if ($App.Selected.Kind -eq 'RBAC') { Update-DetailNote }
}

# Installation du module : processus à part, sans connexion.
function Start-EntraInstall {
    $entra = $App.Entra
    if ($entra.InstallProcess) { return }
    $resultPath = Join-Path ([System.IO.Path]::GetTempPath()) ('GestionAccesBoites-' + [guid]::NewGuid().ToString('N') + '.json')
    try {
        $entra.InstallProcess = Start-Process -FilePath (Get-Process -Id $PID).Path -ArgumentList (Get-GraphWorkerArguments 'Install' $resultPath) -WindowStyle Hidden -PassThru
    }
    catch {
        $entra.State = 'Error'
        $entra.Error = "PowerShell n'a pas pu être lancé : $($_.Exception.Message)"
        Update-EntraView
        return
    }
    $entra.InstallResult = $resultPath
    $entra.InstallStarted = Get-Date
    $entra.InstallError = $null
    $entra.Notice = $null
    $entra.State = 'Installing'
    Write-Log 'Install-Module -Name Microsoft.Graph.Authentication -Scope CurrentUser -Force    # processus séparé' 'cmd'
    Update-EntraView
    if ($App.Selected.Kind -eq 'RBAC') { Update-DetailNote }
}

function Clear-EntraInstall {
    $entra = $App.Entra
    $entra.InstallProcess = $null
    if ($entra.InstallResult -and (Test-Path -LiteralPath $entra.InstallResult)) { Remove-Item -LiteralPath $entra.InstallResult -Force -ErrorAction SilentlyContinue }
    $entra.InstallResult = $null
}

function Receive-EntraInstall {
    $entra = $App.Entra
    $process = $entra.InstallProcess
    if (-not $process.HasExited) {
        if (((Get-Date) - $entra.InstallStarted).TotalMinutes -ge 10) { Stop-EntraLoad }
        return
    }
    $result = if ($entra.InstallResult -and (Test-Path -LiteralPath $entra.InstallResult)) { Read-GraphFile $entra.InstallResult }
    Clear-EntraInstall
    if ($result -and $result.Ok) {
        Write-Log '✓ Module Microsoft.Graph.Authentication installé.'
        $entra.State = 'Idle'
        # Reprend ce qui attendait le module : la liste du formulaire, le contrôle de l'application affichée.
        if ($App.FormOpen) { Start-EntraLoad }
        $policy = $App.Selected
        if ($policy.Kind -eq 'RBAC') {
            $check = $App.EntraChecks[$policy.ObjectId.ToLowerInvariant()]
            if ($check -and $check.Result.Kind -eq 'ModuleMissing') { Start-EntraCheck $policy }
            else { Update-DetailNote }
        }
    }
    else {
        $entra.State = 'Error'
        $entra.Error = if ($result) { "L'installation a échoué : $($result.Error) Vous pouvez aussi lancer vous-même : Install-Module Microsoft.Graph.Authentication -Scope CurrentUser" } else { "L'installation n'a renvoyé aucun résultat." }
        $entra.InstallError = $entra.Error
        Write-Log "✕ $($entra.Error)" 'err'
        if ($App.Selected.Kind -eq 'RBAC') { Update-DetailNote }
    }
    Update-EntraView
}

# Éléments du sélecteur : une application d'entreprise, et les configurations Exchange qui la visent déjà.
function Update-EntraChoices {
    $kindsByApp = @{}
    foreach ($policy in @($App.Policies)) {
        if (-not $policy.AppId) { continue }
        $key = $policy.AppId.ToLowerInvariant()
        $kindsByApp[$key] = @(@($kindsByApp[$key]) + $policy.Kind | Where-Object { $_ } | Sort-Object -Unique)
    }
    $items = foreach ($entraApp in $App.Entra.Apps) {
        $kinds = @($kindsByApp[$entraApp.AppId.ToLowerInvariant()] | Where-Object { $_ })
        $origin = switch ($entraApp.Origin) {
            'Tenant' { 'Inscrite dans ce tenant' }
            'External' { "Application d'un autre éditeur (multilocataire)" }
            default { "Origine inconnue" }
        }
        $tip = "$origin`nID d'objet : $($entraApp.ObjectId)"
        if ($kinds.Count) { $tip += "`nDéjà configurée dans Exchange : $($kinds -join ' et ')" }
        [pscustomobject]@{
            DisplayName          = $entraApp.DisplayName
            AppId                = $entraApp.AppId
            ObjectId             = $entraApp.ObjectId
            Configured           = $kinds -join ' · '
            # Couleur en texte : la liaison WPF convertit un texte en pinceau, mais pas en Visibility depuis un objet PowerShell.
            TagBorder            = if ($kinds.Count) { '#0E6B6B' } else { '#00000000' }
            Tip                  = $tip
        }
    }
    $App.Entra.Suppress = $true
    $UI.FEntraApp.ItemsSource = [object[]]@($items)
    $UI.FEntraApp.SelectedItem = $null
    $App.Entra.Suppress = $false
    Update-EntraView
}

function Find-EntraChoice([string]$AppId) {
    if ($App.Entra.State -ne 'Loaded' -or -not (Test-AppIdFormat $AppId)) { return $null }
    @($UI.FEntraApp.ItemsSource) | Where-Object { $_ -and $_.AppId -eq $AppId } | Select-Object -First 1
}

function Update-EntraView {
    $entra = $App.Entra
    $state = $entra.State
    $busy = $state -eq 'Loading' -or $state -eq 'Installing'
    $hasApps = $state -eq 'Loaded' -and $entra.Apps.Count -gt 0
    Show-El $UI.FEntraPickPanel $hasApps
    Show-El $UI.FEntraLoadBtn (-not $hasApps)
    Show-El $UI.FEntraPlaceholder (-not $UI.FEntraApp.SelectedItem)
    $UI.FEntraLoadBtn.IsEnabled = -not $busy
    $UI.FEntraLoadBtn.Content = switch ($state) {
        'Loading' { 'Connexion à Microsoft Graph…' }
        'Installing' { 'Installation du module…' }
        'ModuleMissing' { 'Installer le module Microsoft Graph' }
        'Error' { 'Réessayer' }
        'Loaded' { 'Actualiser la liste' }
        default { 'Charger les applications Entra ID' }
    }
    Show-El $UI.FEntraActionBtn ($busy -or $hasApps)
    $UI.FEntraActionBtn.Content = if ($busy) { 'Annuler' } else { 'Actualiser' }
    $tenant = if ($App.Session.Tenant) { "du tenant $($App.Session.Tenant)" } else { 'du tenant' }
    $text = switch ($state) {
        'Loading' {
            if ($App.Graph.State -eq 'Ready') { "Lecture des applications d'entreprise dans Entra ID…" }
            elseif ($App.Graph.SlowHint) { "Une fenêtre de connexion Microsoft peut s'ouvrir : connectez-vous avec un compte $tenant. Si elle n'apparaît pas, elle est sans doute derrière une autre fenêtre : cherchez-la dans la barre des tâches." }
            else { "Une fenêtre de connexion Microsoft peut s'ouvrir : connectez-vous avec un compte $tenant. Vous pouvez remplir le reste du formulaire en attendant." }
        }
        'Installing' { "Install-Module Microsoft.Graph.Authentication -Scope CurrentUser : une à deux minutes." }
        'ModuleMissing' { "Le module PowerShell Microsoft.Graph.Authentication n'est pas installé. Il sera installé pour votre compte Windows uniquement (Install-Module -Scope CurrentUser). Sinon, saisissez les ID ci-dessous." }
        'Error' { "Impossible de charger les applications : $($entra.Error) Vous pouvez aussi saisir les ID ci-dessous." }
        'Loaded' {
            if ($hasApps) {
                (Get-Plural $entra.Apps.Count "application d'entreprise" "applications d'entreprise") + " (hors applications Microsoft), lues à $($entra.LoadedAt.ToString('HH:mm')). Tapez les premières lettres d'un nom pour l'atteindre dans la liste."
            }
            else { "Aucune application d'entreprise dans ce tenant, hors applications Microsoft. Saisissez les ID ci-dessous." }
        }
        default { "Connexion à Microsoft Graph en lecture seule (Application.Read.All) pour choisir l'application par son nom. Sinon, saisissez les ID ci-dessous." }
    }
    if ($entra.Notice -and -not $busy) { $text = "$($entra.Notice) $text" }
    $UI.FEntraStatus.Text = $text
    $UI.FEntraStatus.Foreground = Get-Brush $(if ($state -eq 'Error') { '#B42318' } else { '#5A6573' })
}

# Choix explicite dans la liste : l'ID d'application et l'ID d'objet suivent l'application choisie, même saisis à la main.
function Use-EntraChoice($Item) {
    if (-not $Item) { return }
    $App.Form.AutoObjectId = $UI.FObjectId.Text.Trim()
    if ($UI.FAppId.Text.Trim() -ne $Item.AppId) { $UI.FAppId.Text = $Item.AppId }
    else { Update-ExistingPrincipal; Update-PolicyPreview }
    Set-FieldError $UI.FAppId $UI.FAppIdError $null
}

# Nom proposé tant que l'utilisateur ne l'a pas saisi : celui de l'application Entra, sinon (ACL) le nom du groupe.
function Get-AutoDescription {
    $match = Find-EntraChoice $UI.FAppId.Text.Trim()
    if ($match) { return $match.DisplayName }
    if ($UI.FMechRbac.IsChecked) { '' } else { $UI.FGroupName.Text.Trim() }
}

# L'ID d'application saisi ou choisi pilote le sélecteur, l'ID d'objet et le nom affiché.
function Sync-EntraFromAppId {
    if (-not $App.Form -or $null -eq $App.Form.Suppress) { return }
    $match = Find-EntraChoice $UI.FAppId.Text.Trim()
    if ($UI.FEntraApp.SelectedItem -ne $match) {
        $App.Entra.Suppress = $true
        $UI.FEntraApp.SelectedItem = $match
        $App.Entra.Suppress = $false
    }
    Show-El $UI.FEntraPlaceholder (-not $match)
    if ($App.Form.ExistingSp) { return }
    $previous = $App.Form.Suppress
    $App.Form.Suppress = $true
    $objectId = $UI.FObjectId.Text.Trim()
    if ($match) {
        if (-not $objectId -or $objectId -eq $App.Form.AutoObjectId) {
            $UI.FObjectId.Text = $match.ObjectId
            $App.Form.AutoObjectId = $match.ObjectId
            Set-FieldError $UI.FObjectId $UI.FObjectIdError $null
        }
        if ($UI.FObjectId.Text.Trim() -eq $match.ObjectId) {
            $UI.FObjectIdHelp.Text = "Repris d'Entra ID : application d'entreprise « $($match.DisplayName) »."
        }
    }
    elseif ($App.Form.AutoObjectId) {
        if ($objectId -eq $App.Form.AutoObjectId) { $UI.FObjectId.Text = '' }
        $App.Form.AutoObjectId = $null
    }
    if (-not $App.Form.DescTouched) { $UI.FDescription.Text = Get-AutoDescription }
    $App.Form.Suppress = $previous
}
#endregion

function Open-PolicyForm {
    param([hashtable]$Prefill)
    $App.FormOpen = $true
    $App.Selected = $null
    $UI.PolicyList.SelectedIndex = -1
    Set-RightPane 'form'
    $App.Form = @{
        Suppress = $true; AliasTouched = $false; SmtpTouched = $false; DescTouched = $false; GroupsLoaded = $false; GroupsLoading = $false
        ExistingSp = $null; Preselect = $null; Busy = $false; AutoObjectId = $null
    }
    foreach ($box in @($UI.FAppId, $UI.FObjectId, $UI.FDescription, $UI.FGroupName, $UI.FAlias, $UI.FSmtpLocal)) { $box.Text = ''; $box.Tag = $null }
    foreach ($label in @($UI.FAppIdError, $UI.FObjectIdError, $UI.FGroupNameError, $UI.FAliasError, $UI.FError)) { Show-El $label $false }
    $UI.FObjectId.IsEnabled = $true
    $UI.FDescription.IsEnabled = $true
    $UI.FHide.IsChecked = $true
    $UI.FGroupNew.IsChecked = $true
    $UI.FRestrict.IsChecked = $true
    $UI.FMechRbac.IsChecked = $true
    $UI.FRole.ItemsSource = [object[]]$RbacRoleCatalog
    $UI.FRole.SelectedIndex = 0
    $UI.FExisting.ItemsSource = $null
    $UI.FExistingStatus.Text = ''
    $UI.FTitle.Text = "Nouvelle configuration d'accès"
    $App.Entra.Notice = $null
    Update-EntraChoices
    $domains = @($App.Session.Domains | ForEach-Object { $_.Name })
    $UI.FDomain.ItemsSource = [object[]]$domains
    $preferred = if ($App.Session.Tenant) { $App.Session.Tenant } else { $domains | Select-Object -First 1 }
    $UI.FDomain.SelectedItem = $preferred
    $UI.FSubmitBtn.IsEnabled = $true
    $UI.FCancelBtn.IsEnabled = $true
    if ($Prefill) {
        # Migration ACL → RBAC : même application, même groupe.
        $UI.FTitle.Text = "Passer « $($Prefill.From) » en RBAC"
        $UI.FAppId.Text = $Prefill.AppId
        if ($Prefill.Name) { $UI.FDescription.Text = $Prefill.Name; $App.Form.DescTouched = $true }
        $App.Form.Preselect = @($Prefill.Group, $Prefill.GroupName)
        $UI.FGroupExisting.IsChecked = $true
    }
    $App.Form.Suppress = $false
    Update-MechanismView
    Update-GroupModeView
    if ($Prefill) { [void]$UI.FObjectId.Focus() } else { [void]$UI.FAppId.Focus() }
}

function Update-MechanismView {
    $rbac = [bool]$UI.FMechRbac.IsChecked
    Show-El $UI.FObjectIdPanel $rbac
    Show-El $UI.FRolePanel $rbac
    Show-El $UI.FRbacWarn $rbac
    Show-El $UI.FAccessPanel (-not $rbac)
    if ($rbac) {
        $UI.FDescLabel.Text = 'Nom affiché (facultatif)'
        $UI.FDescHelp.Text = "Nom de l'application dans Exchange (New-ServicePrincipal -DisplayName) et dans la liste, par exemple le nom de l'outil."
        $UI.FExistingNote.Text = 'Seuls les membres directs du groupe sont concernés : les membres de groupes imbriqués ne le sont pas.'
    }
    else {
        $UI.FDescLabel.Text = 'Description'
        $UI.FDescHelp.Text = 'Nom affiché dans la liste des applications. Reprend le nom du groupe tant que vous ne le modifiez pas.'
        $UI.FExistingNote.Text = 'Seuls ces groupes sont acceptés par Exchange : un groupe Microsoft 365 (GroupMailbox) est refusé car IsValidSecurityPrincipal = False.'
    }
    if (-not $App.Form.DescTouched -and -not $App.Form.ExistingSp) {
        $previous = $App.Form.Suppress
        $App.Form.Suppress = $true
        $UI.FDescription.Text = Get-AutoDescription
        $App.Form.Suppress = $previous
    }
    if (-not $App.Form.Busy) { $UI.FSubmitBtn.Content = if ($rbac) { 'Attribuer le rôle' } else { 'Créer la politique' } }
    Show-El $UI.FError $false
    Update-ExistingPrincipal
    Update-PolicyPreview
}

# RBAC : si l'application est déjà enregistrée dans Exchange, son ID d'objet est connu et réutilisé.
function Update-ExistingPrincipal {
    $appId = $UI.FAppId.Text.Trim()
    $existing = $null
    if ($UI.FMechRbac.IsChecked -and (Test-AppIdFormat $appId)) {
        $existing = @($App.Policies | Where-Object { $_.Kind -eq 'RBAC' -and $_.AppId -eq $appId }) | Select-Object -First 1
    }
    $previous = $App.Form.Suppress
    $App.Form.Suppress = $true
    if ($existing) {
        $UI.FObjectId.Text = $existing.ObjectId
        $UI.FObjectId.IsEnabled = $false
        Set-FieldError $UI.FObjectId $UI.FObjectIdError $null
        $UI.FObjectIdHelp.Text = "Application déjà enregistrée dans Exchange (« $($existing.Title) ») : elle sera réutilisée."
        $UI.FDescription.Text = $existing.DisplayName
        $UI.FDescription.IsEnabled = $false
    }
    elseif ($App.Form.ExistingSp) {
        $UI.FObjectId.Text = ''
        $UI.FObjectId.IsEnabled = $true
        $UI.FDescription.Text = ''
        $UI.FDescription.IsEnabled = $true
    }
    if (-not $existing) {
        $UI.FObjectIdHelp.Text = "Entra ID › Applications d'entreprise › votre application › Vue d'ensemble › ID d'objet. Ce n'est pas l'« ID d'objet » de la page Inscriptions d'applications."
    }
    $App.Form.ExistingSp = $existing
    $App.Form.Suppress = $previous
    Sync-EntraFromAppId
}

function Close-PolicyForm {
    $App.FormOpen = $false
    if ($App.Policies.Count) { $UI.PolicyList.SelectedItem = $App.Policies[0] }
    else { Set-RightPane 'none' }
}

function Update-GroupModeView {
    $isNew = [bool]$UI.FGroupNew.IsChecked
    Show-El $UI.FNewPanel $isNew
    Show-El $UI.FExistingPanel (-not $isNew)
    if (-not $isNew -and -not $App.Form.GroupsLoaded -and -not $App.Form.GroupsLoading) { Update-GroupChoices }
    Update-PolicyPreview
}

function Update-GroupChoices {
    $App.Form.GroupsLoading = $true
    $UI.FExisting.IsEnabled = $false
    $UI.FExistingStatus.Foreground = Get-Brush '#5A6573'
    $UI.FExistingStatus.Text = 'Chargement des groupes de sécurité…'
    Invoke-Backend -Name 'Get-AclGroupChoices' -Busy 'Chargement des groupes de sécurité…' -OnDone {
        param($r)
        $App.Form.GroupsLoading = $false
        $UI.FExisting.IsEnabled = $true
        if (-not $r.Ok) {
            $UI.FExistingStatus.Foreground = Get-Brush '#B42318'
            $UI.FExistingStatus.Text = "Impossible de charger les groupes : $($r.Error) Ouvrez la liste pour réessayer."
            return
        }
        $items = @(@($r.Data) | Where-Object { $_ })
        $App.Form.GroupsLoaded = $true
        $UI.FExisting.ItemsSource = [object[]]$items
        $UI.FExistingStatus.Text = if ($items.Count) { (Get-Plural $items.Count 'groupe disponible' 'groupes disponibles') + '.' }
        else { 'Aucun groupe de sécurité à extension messagerie dans ce tenant : choisissez « Créer un groupe ».' }
        if ($App.Form.Preselect) {
            $wanted = @($App.Form.Preselect | Where-Object { $_ })
            $match = $items | Where-Object { $wanted -contains $_.PrimarySmtpAddress -or $wanted -contains $_.Name } | Select-Object -First 1
            $App.Form.Preselect = $null
            if ($match) {
                $UI.FExisting.SelectedItem = $match
                $UI.FExistingStatus.Text = "Groupe de la politique ACL repris : ses boîtes membres restent les mêmes."
            }
        }
    }
}

function Get-PolicyFormValues {
    $isNew = [bool]$UI.FGroupNew.IsChecked
    $groupName = $UI.FGroupName.Text.Trim()
    $existing = $UI.FExisting.SelectedItem
    $smtp = if ($UI.FSmtpLocal.Text.Trim() -and $UI.FDomain.SelectedItem) { "$($UI.FSmtpLocal.Text.Trim())@$($UI.FDomain.SelectedItem)" } else { '' }
    $isRbac = [bool]$UI.FMechRbac.IsChecked
    $description = $UI.FDescription.Text.Trim()
    if (-not $description -and -not $isRbac) { $description = if ($isNew) { $groupName } elseif ($existing) { $existing.Name } else { '' } }
    $role = $UI.FRole.SelectedItem
    [pscustomobject]@{
        IsRbac      = $isRbac
        ExistingSp  = $App.Form.ExistingSp
        ObjectId    = $UI.FObjectId.Text.Trim()
        Role        = if ($role) { $role.Role } else { $null }
        RoleShort   = if ($role) { $role.Short } else { $null }
        IsNew       = $isNew
        AppId       = $UI.FAppId.Text.Trim()
        Description = $description
        AccessRight = if ($UI.FDeny.IsChecked) { 'DenyAccess' } else { 'RestrictAccess' }
        GroupName   = $groupName
        Alias       = $UI.FAlias.Text.Trim()
        Smtp        = $smtp
        Hide        = [bool]$UI.FHide.IsChecked
        Existing    = $existing
        ScopeName   = if ($isNew) { $groupName } elseif ($existing) { $existing.Name } else { '' }
    }
}

function Update-PolicyPreview {
    if (-not $UI.FPreview) { return }
    $v = Get-PolicyFormValues
    $appId = if ($v.AppId) { $v.AppId } else { '<ID d''application>' }
    $lines = @()
    if ($v.IsNew) {
        $name = if ($v.GroupName) { $v.GroupName } else { '<nom du groupe>' }
        $alias = if ($v.Alias) { $v.Alias } else { '<alias>' }
        $scope = if ($v.Smtp) { $v.Smtp } else { '<adresse du groupe>' }
        $lines += "New-DistributionGroup -Name `"$name`" -Alias `"$alias`" -Type `"Security`" -PrimarySmtpAddress `"$scope`""
        if ($v.Hide) { $lines += "Set-DistributionGroup -Identity `"$scope`" -HiddenFromAddressListsEnabled `$true" }
    }
    else {
        $scope = if ($v.Existing) { $v.Existing.PrimarySmtpAddress } else { '<groupe existant>' }
        if (-not $v.IsRbac) { $lines += "Get-Recipient -Identity `"$scope`"    # vérifie IsValidSecurityPrincipal" }
    }
    if ($v.IsRbac) {
        $groupName = if ($v.ScopeName) { $v.ScopeName } else { '<groupe>' }
        $scopeName = 'Scope_' + ($groupName -replace '[^A-Za-z0-9_-]', '_')
        $objectId = if ($v.ObjectId) { $v.ObjectId } else { '<ID d''objet>' }
        $role = if ($v.Role) { $v.Role } else { '<rôle>' }
        $lines += "Get-DistributionGroup -Identity `"$scope`"    # lit le DistinguishedName du groupe"
        $lines += "New-ManagementScope -Name `"$scopeName`" -RecipientRestrictionFilter `"MemberOfGroup -eq '<DN du groupe>'`"    # sauf si une portée existe déjà pour ce groupe"
        if ($v.ExistingSp) { $lines += "# Principal de service déjà enregistré : New-ServicePrincipal n'est pas relancé" }
        else {
            $display = if ($v.Description) { " -DisplayName `"$($v.Description)`"" } else { '' }
            $lines += "New-ServicePrincipal -AppId `"$appId`" -ObjectId `"$objectId`"$display"
        }
        $lines += "New-ManagementRoleAssignment -App `"$objectId`" -Role `"$role`" -CustomResourceScope `"$scopeName`""
    }
    else {
        $description = if ($v.Description) { $v.Description } else { '<description>' }
        $lines += "New-ApplicationAccessPolicy -AppId `"$appId`" -PolicyScopeGroupId `"$scope`" -AccessRight `"$($v.AccessRight)`" -Description `"$description`""
    }
    $UI.FPreview.Text = $lines -join "`n"
}

function Test-AppIdFormat([string]$Value) {
    $Value -match '^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$'
}

function Test-PolicyForm($Values) {
    $valid = $true
    if (-not $Values.AppId) {
        Set-FieldError $UI.FAppId $UI.FAppIdError "Collez l'ID d'application (client) de l'application Entra."
        $valid = $false
    }
    elseif (-not (Test-AppIdFormat $Values.AppId)) {
        Set-FieldError $UI.FAppId $UI.FAppIdError "Cet ID n'a pas le format attendu (8-4-4-4-12 caractères hexadécimaux). Copiez-le depuis la page Vue d'ensemble de l'application."
        $valid = $false
    }
    if ($Values.IsRbac -and -not $Values.ExistingSp) {
        if (-not $Values.ObjectId) {
            Set-FieldError $UI.FObjectId $UI.FObjectIdError "Collez l'ID d'objet de l'application d'entreprise (Entra › Applications d'entreprise › Vue d'ensemble)."
            $valid = $false
        }
        elseif (-not (Test-AppIdFormat $Values.ObjectId)) {
            Set-FieldError $UI.FObjectId $UI.FObjectIdError "Cet ID n'a pas le format attendu (8-4-4-4-12 caractères hexadécimaux)."
            $valid = $false
        }
        elseif ($Values.ObjectId -eq $Values.AppId) {
            Set-FieldError $UI.FObjectId $UI.FObjectIdError "C'est l'ID d'application. L'ID d'objet est une autre valeur, affichée sur la page Applications d'entreprise."
            $valid = $false
        }
        else {
            $entraApp = Find-EntraChoice $Values.AppId
            if ($entraApp -and $entraApp.ObjectId -ne $Values.ObjectId) {
                Set-FieldError $UI.FObjectId $UI.FObjectIdError "Dans Entra ID, l'application d'entreprise « $($entraApp.DisplayName) » a l'ID d'objet $($entraApp.ObjectId). L'ID saisi vient sans doute de la page Inscriptions d'applications : choisissez à nouveau l'application dans la liste ci-dessus pour corriger."
                $valid = $false
            }
        }
    }
    if ($Values.IsRbac -and -not $Values.Role) {
        $UI.FErrorText.Text = 'Choisissez le rôle Exchange à attribuer.'
        Show-El $UI.FError $true
        $valid = $false
    }
    if ($Values.IsNew) {
        if (-not $Values.GroupName) {
            Set-FieldError $UI.FGroupName $UI.FGroupNameError 'Donnez un nom au groupe, par exemple ACL_MonApplication_BoitesPartagees.'
            $valid = $false
        }
        $aliasProblem = $null
        if (-not $Values.Alias) { $aliasProblem = "Renseignez l'alias du groupe." }
        elseif ($Values.Alias -notmatch '^[A-Za-z0-9._-]+$') { $aliasProblem = "L'alias ne peut contenir que des lettres sans accent, des chiffres, des points, des tirets et des traits de soulignement." }
        elseif (-not $UI.FSmtpLocal.Text.Trim()) { $aliasProblem = "Renseignez l'adresse e-mail du groupe." }
        elseif ($UI.FSmtpLocal.Text.Trim() -notmatch '^[A-Za-z0-9._-]+$') { $aliasProblem = "L'adresse ne peut contenir que des lettres sans accent, des chiffres, des points, des tirets et des traits de soulignement." }
        elseif (-not $UI.FDomain.SelectedItem) { $aliasProblem = "Choisissez le domaine de l'adresse." }
        if ($aliasProblem) {
            $UI.FAliasError.Text = $aliasProblem
            Show-El $UI.FAliasError $true
            $valid = $false
        }
    }
    elseif (-not $Values.Existing) {
        $UI.FErrorText.Text = 'Choisissez un groupe de sécurité existant, ou passez sur « Créer un groupe ».'
        Show-El $UI.FError $true
        $valid = $false
    }
    if ($valid -and $Values.ScopeName -and $Values.IsRbac -and $Values.ExistingSp) {
        $duplicate = @($Values.ExistingSp.Roles | Where-Object { $_.Role -eq $Values.Role -and $_.GroupName -eq $Values.ScopeName }).Count
        if ($duplicate) {
            $UI.FErrorText.Text = "Cette application a déjà le rôle $($Values.RoleShort) sur le groupe « $($Values.ScopeName) ». Sélectionnez-la dans la liste pour gérer ses boîtes."
            Show-El $UI.FError $true
            $valid = $false
        }
    }
    elseif ($valid -and $Values.ScopeName -and -not $Values.IsRbac) {
        $duplicate = @($App.Policies | Where-Object { $_.Kind -eq 'ACL' -and $_.AppId -eq $Values.AppId -and $_.ScopeName -eq $Values.ScopeName }).Count
        if ($duplicate) {
            $UI.FErrorText.Text = "Cette application a déjà une politique sur le groupe « $($Values.ScopeName) ». Sélectionnez-la dans la liste pour gérer ses boîtes."
            Show-El $UI.FError $true
            $valid = $false
        }
    }
    $valid
}

function Submit-PolicyForm {
    Show-El $UI.FError $false
    $v = Get-PolicyFormValues
    if (-not (Test-PolicyForm $v)) { return }
    if ($v.IsRbac) { Submit-RbacForm $v; return }
    $arguments = @{
        AppId       = $v.AppId
        Description = $v.Description
        AccessRight = $v.AccessRight
        GroupMode   = if ($v.IsNew) { 'New' } else { 'Existing' }
    }
    if ($v.IsNew) {
        $arguments.GroupName = $v.GroupName
        $arguments.Alias = $v.Alias
        $arguments.PrimarySmtpAddress = $v.Smtp
        $arguments.HideFromAddressLists = $v.Hide
    }
    else {
        $arguments.ExistingGroup = $v.Existing.PrimarySmtpAddress
    }
    $UI.FSubmitBtn.IsEnabled = $false
    $UI.FSubmitBtn.Content = 'Création…'
    $UI.FCancelBtn.IsEnabled = $false
    Invoke-Backend -Name 'New-AclPolicy' -Arguments $arguments -Context @{ AppId = $v.AppId; ScopeName = $v.ScopeName; IsNew = $v.IsNew } `
        -Busy "Création de la politique d'accès…" -OnDone {
        param($r, $ctx)
        $UI.FSubmitBtn.IsEnabled = $true
        $UI.FSubmitBtn.Content = 'Créer la politique'
        $UI.FCancelBtn.IsEnabled = $true
        if (-not $r.Ok) {
            $UI.FErrorText.Text = $r.Error
            Show-El $UI.FError $true
            Set-Status "La politique n'a pas été créée." 'error'
            return
        }
        $scopeName = if ($r.Data.ScopeName) { $r.Data.ScopeName } else { $ctx.ScopeName }
        $App.FormOpen = $false
        $App.OpenAddAfterLoad = $true
        Set-Status "Politique créée sur le groupe $scopeName. Ajoutez maintenant les boîtes concernées." 'success'
        Update-PolicyList -SelectMatch @{ AppId = $ctx.AppId; ScopeName = $scopeName }
    }
}

function Submit-RbacForm($Values) {
    $arguments = @{
        AppId       = $Values.AppId
        ObjectId    = $Values.ObjectId
        DisplayName = $Values.Description
        Role        = $Values.Role
        GroupMode   = if ($Values.IsNew) { 'New' } else { 'Existing' }
    }
    if ($Values.IsNew) {
        $arguments.GroupName = $Values.GroupName
        $arguments.Alias = $Values.Alias
        $arguments.PrimarySmtpAddress = $Values.Smtp
        $arguments.HideFromAddressLists = $Values.Hide
    }
    else {
        $arguments.ExistingGroup = $Values.Existing.PrimarySmtpAddress
    }
    $App.Form.Busy = $true
    $UI.FSubmitBtn.IsEnabled = $false
    $UI.FSubmitBtn.Content = 'Configuration…'
    $UI.FCancelBtn.IsEnabled = $false
    Invoke-Backend -Name 'New-RbacConfig' -Arguments $arguments -Context @{ AppId = $Values.AppId; IsNew = $Values.IsNew; Short = $Values.RoleShort } `
        -Busy 'Configuration RBAC for Applications…' -OnDone {
        param($r, $ctx)
        $App.Form.Busy = $false
        $UI.FSubmitBtn.IsEnabled = $true
        $UI.FSubmitBtn.Content = 'Attribuer le rôle'
        $UI.FCancelBtn.IsEnabled = $true
        if (-not $r.Ok) {
            $UI.FErrorText.Text = $r.Error
            Show-El $UI.FError $true
            Set-Status "La configuration RBAC n'a pas abouti." 'error'
            return
        }
        $App.FormOpen = $false
        $App.OpenAddAfterLoad = $ctx.IsNew
        Set-Status "Rôle $($ctx.Short) attribué sur le groupe $($r.Data.GroupName). Étape suivante : retirer la permission Mail.* « Application » de l'application dans Entra ID." 'success'
        Update-PolicyList -SelectMatch @{ Kind = 'RBAC'; AppId = $ctx.AppId }
    }
}
#endregion

#region ---------- Confirmation ----------
function Show-Confirm {
    param([string]$Title, [string]$Body, [string[]]$Items, [string]$OkText, [string]$TypeToConfirm, [scriptblock]$OnConfirm, $Context)
    $UI.ConfirmTitle.Text = $Title
    $UI.ConfirmBody.Text = $Body
    if ($Items) {
        $shown = @($Items | Select-Object -First 8)
        $text = $shown -join "`n"
        if ($Items.Count -gt 8) { $text += "`n… et $($Items.Count - 8) autre(s)" }
        $UI.ConfirmList.Text = $text
        Show-El $UI.ConfirmListBox $true
    }
    else { Show-El $UI.ConfirmListBox $false }
    $UI.ConfirmOkBtn.Content = $OkText
    $App.Confirm = @{ OnConfirm = $OnConfirm; Context = $Context; Type = $TypeToConfirm }
    if ($TypeToConfirm) {
        $UI.ConfirmTypeLabel.Text = "Pour confirmer, tapez $TypeToConfirm"
        $UI.ConfirmTypeBox.Text = ''
        Show-El $UI.ConfirmTypePanel $true
        $UI.ConfirmOkBtn.IsEnabled = $false
    }
    else {
        Show-El $UI.ConfirmTypePanel $false
        $UI.ConfirmOkBtn.IsEnabled = $true
    }
    $UI.MainView.IsEnabled = $false
    Show-El $UI.Overlay $true
    if ($TypeToConfirm) { [void]$UI.ConfirmTypeBox.Focus() } else { [void]$UI.ConfirmCancelBtn.Focus() }
}

function Close-Confirm([bool]$Accepted) {
    $pending = $App.Confirm
    $App.Confirm = $null
    Show-El $UI.Overlay $false
    $UI.MainView.IsEnabled = $true
    if ($Accepted -and $pending) { & $pending.OnConfirm $pending.Context }
}
#endregion

#region ---------- Câblage des événements ----------
$UI.ConnectBtn.Add_Click({ Start-Connect })
$UI.UpnBox.Add_KeyDown({ param($s, $e) if ($e.Key -eq 'Return') { Start-Connect } })
$UI.UpnBox.Add_TextChanged({ if ($UI.UpnBox.Tag) { Set-FieldError $UI.UpnBox $UI.UpnError $null } })
$UI.InstallBtn.Add_Click({ Install-ExchangeModule })
$UI.DisconnectBtn.Add_Click({
        Invoke-Backend -Name 'Disconnect-AclTenant' -Busy 'Déconnexion…' -OnDone {
            param($r)
            Reset-Session
            Set-Status "Déconnecté d'Exchange Online." 'info'
        }
    })

$UI.RefreshBtn.Add_Click({ Update-PolicyList -SelectIdentity $(if ($App.Selected) { $App.Selected.Identity }) })
$UI.PolicyRetryBtn.Add_Click({ Update-PolicyList })
$UI.NewPolicyBtn.Add_Click({ Open-PolicyForm })
$UI.EmptyCreateBtn.Add_Click({ Open-PolicyForm })
$UI.PolicyList.Add_SelectionChanged({
        $item = $UI.PolicyList.SelectedItem
        if ($item) { Show-Policy $item }
    })

$UI.CopyAppIdBtn.Add_Click({
        if ($App.Selected) {
            [System.Windows.Clipboard]::SetText($App.Selected.AppId)
            Set-Status "ID d'application copié dans le presse-papiers." 'success'
        }
    })
$UI.DeletePolicyBtn.Add_Click({ Start-DeletePolicy })
$UI.MigrateBtn.Add_Click({ Start-MigrateToRbac })
$UI.EntraCheckBtn.Add_Click({
        switch ([string]$UI.EntraCheckBtn.Tag) {
            'check' { Start-EntraCheck $App.Selected }
            'cancel' { Stop-EntraCheck $App.Selected }
            'install' { Start-EntraInstall }
        }
    })
# Le détail prend la hauteur visible (arrondie vers le bas : sinon l'arrondi de mise en page fait apparaître une barre de défilement vide).
$UI.DetailView.Add_SizeChanged({ $UI.DetailBody.Height = [Math]::Max(0, [Math]::Floor($UI.DetailView.ActualHeight) - 1) })

# Boutons « Retirer… » générés par le modèle de la liste des rôles : un seul gestionnaire au niveau de la liste.
$UI.RbacRoles.AddHandler([System.Windows.Controls.Primitives.ButtonBase]::ClickEvent, [System.Windows.RoutedEventHandler] {
        param($s, $e)
        $role = $e.OriginalSource.Tag
        if ($role) { Start-RemoveRbacRole $role }
    })
$UI.RbacRoleCombo.Add_SelectionChanged({ Update-RbacAddButton })
$UI.RbacAddRoleBtn.Add_Click({ Start-AddRbacRole })
$UI.RbacScopePicker.Add_SelectionChanged({
        $target = $UI.RbacScopePicker.SelectedItem
        if ($App.PickerSuppress -or -not $target -or -not $App.Selected) { return }
        $App.RbacTarget = $target
        $UI.DetailGroup.Text = "$($target.GroupName)   ·   chargement…"
        Show-El $UI.AddPanel $false
        $UI.MemberFilter.Text = ''
        Update-RbacAddRow
        Update-MemberList
    })

$UI.MemberFilter.Add_TextChanged({ if ($App.Scope) { Show-Members } })
$UI.MembersGrid.Add_SelectionChanged({ Update-MemberButtons })
$UI.MembersGrid.Add_PreviewKeyDown({ param($s, $e) if ($e.Key -eq 'Delete' -and $UI.RemoveBtn.IsEnabled) { $e.Handled = $true; Start-RemoveMembers } })
$UI.RemoveBtn.Add_Click({ Start-RemoveMembers })
$UI.TestBtn.Add_Click({ Start-AccessTest })
$UI.AddBtn.Add_Click({ Open-AddPanel })
$UI.MembersRetryBtn.Add_Click({ Update-MemberList })
$UI.MembersEmptyBtn.Add_Click({
        if ($App.EmptyAction -eq 'clear') { $UI.MemberFilter.Text = '' } else { Open-AddPanel }
    })
$UI.AdhocBtn.Add_Click({ Start-AdhocTest })
$UI.AdhocBox.Add_KeyDown({ param($s, $e) if ($e.Key -eq 'Return') { Start-AdhocTest } })

$UI.AddCloseBtn.Add_Click({ Show-El $UI.AddPanel $false; $App.SearchSeq++; Update-EmptyAction })
$UI.AddSearchBtn.Add_Click({ Start-MailboxSearch })
$UI.AddRetryBtn.Add_Click({ Start-MailboxSearch })
$UI.AddSearchBox.Add_KeyDown({ param($s, $e) if ($e.Key -eq 'Return') { Start-MailboxSearch } })
foreach ($segment in @($UI.KindShared, $UI.KindUser, $UI.KindAll)) { $segment.Add_Checked({ Start-MailboxSearch }) }
$UI.AddResults.Add_SelectionChanged({ Update-AddSelection })
$UI.AddConfirmBtn.Add_Click({ Start-AddMembers })

$UI.FAppId.Add_TextChanged({ if ($UI.FAppId.Tag) { Set-FieldError $UI.FAppId $UI.FAppIdError $null }; Update-ExistingPrincipal; Update-PolicyPreview })
$UI.FObjectId.Add_TextChanged({ if ($UI.FObjectId.Tag) { Set-FieldError $UI.FObjectId $UI.FObjectIdError $null }; Update-PolicyPreview })
$UI.FObjectId.Add_LostKeyboardFocus({
        $value = $UI.FObjectId.Text.Trim()
        if ($value -and -not (Test-AppIdFormat $value)) {
            Set-FieldError $UI.FObjectId $UI.FObjectIdError "Cet ID n'a pas le format attendu (8-4-4-4-12 caractères hexadécimaux)."
        }
        elseif ($value -and $value -eq $UI.FAppId.Text.Trim()) {
            Set-FieldError $UI.FObjectId $UI.FObjectIdError "C'est l'ID d'application. L'ID d'objet est une autre valeur, affichée sur la page Applications d'entreprise."
        }
    })
$UI.FEntraLoadBtn.Add_Click({ if ($App.Entra.State -eq 'ModuleMissing') { Start-EntraInstall } else { Start-EntraLoad } })
$UI.FEntraActionBtn.Add_Click({ if ($App.Entra.RequestId -or $App.Entra.InstallProcess) { Stop-EntraLoad } else { Start-EntraLoad } })
$UI.FEntraApp.Add_SelectionChanged({
        Show-El $UI.FEntraPlaceholder (-not $UI.FEntraApp.SelectedItem)
        if ($App.Entra.Suppress -or $App.Form.Suppress) { return }
        Use-EntraChoice $UI.FEntraApp.SelectedItem
    })
# Choisir à nouveau la même application (liste rouverte) rétablit son ID d'objet.
$UI.FEntraApp.Add_DropDownClosed({ if (-not $App.Form.Suppress) { Use-EntraChoice $UI.FEntraApp.SelectedItem } })
$UI.FMechRbac.Add_Checked({ Update-MechanismView })
$UI.FMechAcl.Add_Checked({ Update-MechanismView })
$UI.FRole.Add_SelectionChanged({ Show-El $UI.FError $false; Update-PolicyPreview })
$UI.FAppId.Add_LostKeyboardFocus({
        $value = $UI.FAppId.Text.Trim()
        if ($value -and -not (Test-AppIdFormat $value)) {
            Set-FieldError $UI.FAppId $UI.FAppIdError "Cet ID n'a pas le format attendu (8-4-4-4-12 caractères hexadécimaux)."
        }
    })
$UI.FDescription.Add_TextChanged({ if (-not $App.Form.Suppress) { $App.Form.DescTouched = $true }; Update-PolicyPreview })
$UI.FGroupName.Add_TextChanged({
        if ($UI.FGroupName.Tag) { Set-FieldError $UI.FGroupName $UI.FGroupNameError $null }
        if ($App.Form.Suppress) { return }
        $App.Form.Suppress = $true
        if (-not $App.Form.AliasTouched -or -not $App.Form.SmtpTouched) { Show-El $UI.FAliasError $false }
        $alias = ConvertTo-Alias $UI.FGroupName.Text
        if (-not $App.Form.AliasTouched) { $UI.FAlias.Text = $alias }
        if (-not $App.Form.SmtpTouched) { $UI.FSmtpLocal.Text = $alias }
        if (-not $App.Form.DescTouched -and -not $App.Form.ExistingSp) { $UI.FDescription.Text = Get-AutoDescription }
        $App.Form.Suppress = $false
        Update-PolicyPreview
    })
$UI.FAlias.Add_TextChanged({ if (-not $App.Form.Suppress) { $App.Form.AliasTouched = $true; Show-El $UI.FAliasError $false }; Update-PolicyPreview })
$UI.FSmtpLocal.Add_TextChanged({ if (-not $App.Form.Suppress) { $App.Form.SmtpTouched = $true; Show-El $UI.FAliasError $false }; Update-PolicyPreview })
$UI.FDomain.Add_SelectionChanged({ Update-PolicyPreview })
$UI.FHide.Add_Click({ Update-PolicyPreview })
$UI.FGroupNew.Add_Checked({ Update-GroupModeView })
$UI.FGroupExisting.Add_Checked({ Update-GroupModeView })
$UI.FExisting.Add_SelectionChanged({ Show-El $UI.FError $false; Update-PolicyPreview })
$UI.FExisting.Add_DropDownOpened({ if (-not $App.Form.GroupsLoaded -and -not $App.Form.GroupsLoading) { Update-GroupChoices } })
$UI.FRestrict.Add_Checked({ Update-PolicyPreview })
$UI.FDeny.Add_Checked({ Update-PolicyPreview })
$UI.FCancelBtn.Add_Click({ Close-PolicyForm })
$UI.FSubmitBtn.Add_Click({ Submit-PolicyForm })

$UI.ConfirmCancelBtn.Add_Click({ Close-Confirm $false })
$UI.ConfirmOkBtn.Add_Click({ Close-Confirm $true })
$UI.ConfirmTypeBox.Add_TextChanged({
        if ($App.Confirm -and $App.Confirm.Type) { $UI.ConfirmOkBtn.IsEnabled = ($UI.ConfirmTypeBox.Text.Trim() -eq $App.Confirm.Type) }
    })

$UI.ToggleLogBtn.Add_Click({ Show-Log (-not $App.LogVisible) })
$UI.CopyLogBtn.Add_Click({
        if ($UI.LogBox.Text) {
            [System.Windows.Clipboard]::SetText($UI.LogBox.Text)
            Set-Status 'Journal copié dans le presse-papiers.' 'success'
        }
    })
$UI.ClearLogBtn.Add_Click({ $UI.LogBox.Clear(); $App.LogCount = 0; Update-LogToggle })

$Window.Add_PreviewKeyDown({
        param($s, $e)
        if ($UI.Overlay.Visibility -eq 'Visible') {
            if ($e.Key -eq 'Escape') { $e.Handled = $true; Close-Confirm $false }
            return
        }
        if ($e.Key -eq 'F5' -and $App.Session) {
            $e.Handled = $true
            Update-PolicyList -SelectIdentity $(if ($App.Selected) { $App.Selected.Identity })
        }
    })

$Window.Add_Loaded({ Initialize-Environment })
$Window.Add_Closing({
        $App.Timer.Stop()
        Stop-GraphSession -Silent
        if ($App.Current) {
            try { [void]$App.Current.PS.BeginStop($null, $null) } catch { }
        }
        elseif ($App.Session -and -not $App.Demo) {
            try {
                $ps = [powershell]::Create()
                $ps.Runspace = $App.Runspace
                [void]$ps.AddCommand('Disconnect-ExchangeOnline').AddParameter('Confirm', $false)
                $handle = $ps.BeginInvoke()
                [void]$handle.AsyncWaitHandle.WaitOne(5000)
            }
            catch { }
        }
    })
$Window.Dispatcher.Add_UnhandledException({
        param($s, $e)
        try {
            Write-Log ("✕ Erreur interne : " + $e.Exception.Message) 'err'
            Set-Status 'Une erreur interne est survenue (détails dans le journal).' 'error'
        }
        catch { }
        $e.Handled = $true
    })
#endregion

#region ---------- Démarrage ----------
if ($App.Demo) {
    Show-El $UI.DemoBadge $true
    $Window.Title += ' — démo'
}
Update-Header
Update-LogToggle
Set-View 'connect'
Start-Worker
$App.Timer.Start()

$ErrorActionPreference = 'Continue'
$script:WindowOpened = $true
[void]$Window.ShowDialog()

try { $App.Runspace.CloseAsync() } catch { }
#endregion
