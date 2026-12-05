param([Parameter(Mandatory=$true)][string]$AgentPath, [switch]$AllDateFormats)
$ErrorActionPreference = 'Stop'
$instant = [datetime]::new(2026,12,5,12,34,56,[DateTimeKind]::Utc).AddMilliseconds(789)
if ($AllDateFormats) {
    $root = Split-Path -Parent (Split-Path -Parent $AgentPath)
    $results = foreach ($file in Get-ChildItem -LiteralPath $root -Filter '*.ps1' -Recurse) {
        $tokens = $null; $parseErrors = $null
        $tree = [System.Management.Automation.Language.Parser]::ParseFile($file.FullName,[ref]$tokens,[ref]$parseErrors)
        if ($parseErrors.Count) { throw 'Collector syntax error' }
        $calls = $tree.FindAll({ param($node)
            $node -is [System.Management.Automation.Language.InvokeMemberExpressionAst] -and
            $node.Member.Value -eq 'ToString' -and $node.Arguments.Count -ge 1 -and
            $node.Arguments[0] -is [System.Management.Automation.Language.StringConstantExpressionAst] -and
            $node.Arguments[0].Value -match 'yyyy'
        },$true)
        foreach ($call in $calls) {
            $format = $call.Arguments[0].Value
            foreach ($culture in @('en-US','ar-SA','th-TH')) {
                [System.Threading.Thread]::CurrentThread.CurrentCulture = [System.Globalization.CultureInfo]::GetCultureInfo($culture)
                if ($call.Arguments.Count -eq 1) { $value = $instant.ToString($format) }
                elseif ($call.Arguments.Count -eq 2 -and $call.Arguments[1].Extent.Text -match '^\[System.Globalization.CultureInfo\]::InvariantCulture$') { $value = $instant.ToString($format,[System.Globalization.CultureInfo]::InvariantCulture) }
                else { throw 'Date formatter needs explicit review' }
                [pscustomobject]@{ file=$file.Name; line=$call.Extent.StartLineNumber; culture=$culture; value=$value }
            }
        }
    }
    $results | ConvertTo-Json -Compress
    exit
}
$tokens = $null; $parseErrors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($AgentPath, [ref]$tokens, [ref]$parseErrors)
if ($parseErrors.Count) { throw 'Agent syntax error' }
$functions = @($ast.FindAll({ param($node) $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'Get-Iso' }, $true))
if ($functions.Count -ne 1) { throw 'Expected one agent date formatter' }
# Load only the production formatter; this unit test performs no host collection or network calls.
. ([scriptblock]::Create($functions[0].Extent.Text))
$results = foreach ($culture in @('en-US','ar-SA','th-TH')) {
    [System.Threading.Thread]::CurrentThread.CurrentCulture = [System.Globalization.CultureInfo]::GetCultureInfo($culture)
    [System.Threading.Thread]::CurrentThread.CurrentUICulture = [System.Globalization.CultureInfo]::GetCultureInfo($culture)
    [pscustomobject]@{ culture = $culture; timestamp = (Get-Iso $instant); missing = (Get-Iso $null) }
}
$results | ConvertTo-Json -Compress
