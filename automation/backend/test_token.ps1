$wazuh_url = "https://10.70.65.155:55000"
$user = "READ_ONLY_API"
$pass = "Jaihind@12#$"

# Trust All Certs for testing environment
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
add-type @"
    using System.Net;
    using System.Security.Cryptography.X509Certificates;
    public class TrustAllCertsPolicy : ICertificatePolicy {
        public bool CheckValidationResult(
            ServicePoint srvPoint, X509Certificate certificate,
            WebRequest request, int certificateProblem) {
            return true;
        }
    }
"@
[Net.ServicePointManager]::CertificatePolicy = new-object TrustAllCertsPolicy

try {
    Write-Host "Authenticating with Wazuh..."
    $auth = [Convert]::ToBase64String([Text.Encoding]::ASCII.GetBytes("${user}:${pass}"))
    $auth_headers = @{ "Authorization" = "Basic $auth" }
    
    $token_res = Invoke-RestMethod -Uri "${wazuh_url}/security/user/authenticate" -Headers $auth_headers -Method Get
    $token = $token_res.data.token
    Write-Host "Auth Success! Token retrieved."

    $headers = @{ "Authorization" = "Bearer $token" }
    $response = Invoke-RestMethod -Uri "${wazuh_url}/agents" -Headers $headers -Method Get
    Write-Host "Fetching Agents..."
    $response.data.affected_items | Select-Object -First 5 | Format-Table id, name, ip, status
}
catch {
    Write-Host "Error: $_"
}
