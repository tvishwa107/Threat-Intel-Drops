# Hunting the Contagious Interviewers


## Executive Summary
- Analyzed five obfuscated JavaScript implants associated with the Contagious Interview campaign, also known as WaterPlum.
- Identified a consistent three-module architecture responsible for credential collection, filesystem exfiltration and remote command execution.
- Observed configuration differences across otherwise closely related samples, supporting previous assessments of operational segmentation.
- Developed two YARA rules covering different stages of malware analysis.
- Used four malware-embedded C2 addresses to find 22 additional candidate infrastructure addresses through infrastructure hunting.


## Scope And Methodology
The objective of this investigation is to demonstrate an end-to-end malware hunting methodology:  
1. Reverse engineer a malware sample to understand its capabilities and extract actionable artifacts.  
2. Identify related samples and assess similarities and differences.  
3. Develop detection and hunting rules at different stages of analysis.  
4. Pivot from malware-derived indicators to discover associated infrastructure.  

Let's get started! 
 



For our initial analysis, we can pull up a JavaScript sample from MalwareBazaar (bazaar.abuse.ch) tagged as Contagious Interview (44fe754a01619e7a354028126a1e339c5995f7ca7a8c7b9fe4975cd966c785e0). 
We can see this one is heavily obfuscated using techniques consistent with obfuscator.io, which is very on-brand for this type of attack. It's exceptionally difficult to read as is, but the npm project Synchrony can reverse many of these obfuscation transformations. 

```py title="Deobfuscation Using Synchrony"
npx deobfuscator 44fe754a01619e7a354028126a1e339c5995f7ca7a8c7b9fe4975cd966c785e0.js -o 44fe754a01619e7a354028126a1e339c5995f7ca7a8c7b9fe4975cd966c785e0_deobf.js
```


## Reverse Engineering an In-The-Wild JS Sample

From the new file, we can almost instantly see suggestions of the family/backdoor being used: 
8085/8086/8087 - Ports are consistent with [previously documented OTTERCOOKIE infrastructure](Ottercookie.md).

We can also see the use of socket.io, and several imports confirming NodeJS (a runtime frequently leveraged in this campaign). If some of the required packages are missing, the script installs them. 

![Sample Installing Necessary NPM Packages](img/nodejs_socket_io_pkg_install.png)


The implant exhibits explicit cross-platform awareness, accounting for Windows, macOS, Linux and WSL. Particularly noteworthy is its handling of WSL, where multiple modules attempt to collect data from the underlying Windows host despite executing within a Linux environment. This is especially relevant given the campaign's targeting of software developers, who may routinely operate across both environments.

<div style="display: grid; grid-template-columns: repeat(auto-fit, minmax(min(100%, 280px), 1fr)); gap: 16px;">

  <figure style="margin: 0;">
    <a href="../img/wsl_browser.png">
      <img src="../img/wsl_browser.png" width="100%">
    </a>
    <figcaption>
      Figure 2a: WSL-aware browser path resolution
    </figcaption>
  </figure>

  <figure style="margin: 0;">
    <a href="../img/wsl_clipboard.png">
      <img src="../img/wsl_clipboard.png" width="100%">
    </a>
    <figcaption>
      Figure 2b: WSL-aware clipboard collection
    </figcaption>
  </figure>

</div>


It drops 3 files, each of which has a separate purpose and effectively functions as a module. Each of these is launched separately, with a five-hour restart threshold to ensure the process isn't stale. 


![Ottercookie Backdoor Organization](img/ottercookie_organization.png)

- **pid.1.1.lock - ldbScript:** *Node.js script, steals wallet/browser data and sends to port 8085 on the C2*
    - Attempts to recover browser credentials using platform-specific decryption mechanisms, using PowerShell for DPAPI decryption of master keys on windows, secret-tool\python's secretstorage on linux, security find-generic-password on MAC. 
    - Steals login.keychain-db on MAC, and uploads Brave Wallet if present. 
    - Steals cryptowallet browser extension data, some interesting wallets below.

|Wallet Name| Extension ID| 
| :---: | :---: |
|Martian Wallet|efbglgofoippbgcjepnhiblaibcnclgk||
|Petra Wallet|ejjladinnckdgjemekebdpeokbikhfci||
|Sollet|fhmfendgdocmcbmfikdcogofphimnkno||
|Ctrl / XDEFI Wallet|hmeobnfnfcmdkdcmlblgagmfpfboieaf||
|Coinbase Wallet|hnfanknocfeofbddgcijnmhnfnkdnaad||
|Bitget / BitKeep|jiidiaalihmmhddjgbnbgdfflelocpak||
|Polkadot.js|mopnmbcafieddcagagdcbnhejhlodfdd||


- **pid.1.2.lock - autouploadScript:** *Node.js Script, used for exfiltration of files to port 8086 on the C2.*
    - Prioritizes development project folders - GoogleDrive/OneDrive, coding projects or development directories, other than the usual Desktop/Documents/Downloads
    - Targeted files have to be under 5MB, and particularly, .config, .env, crypto-wallet files, cert files (.pem, .pfx, etc.) recovery and backup files, RSA-keys, various document files (.docx, .pdf, .db, .sqlite-db, ".old",".orig",".save",".swp"), screenshot files, images, markdown, and yaml files, among others.
    - Runs powershell commands using Get-CimInstance or Get-PSDrive to get target drives
    - Maintains a per-victim inventory of received files, by validating uploaded file metadata using HMAC-SHA256 rather than only validating contents using sha256. 



- **pid.1.3.lock aka socketScript:** *Node.js script, used to communicate with the C2 on port 8087.*
    - Installs socket.io-client for communication with the C2 by sending host info to /api/notify
    - Implant converts its configured HTTP(S) C2 URL into a corresponding WebSocket (WS/WSS) URL for Socket.IO-based communication. All five analyzed samples specify HTTP endpoints, resulting in unencrypted WebSocket connections, and all observed remote command functionality is handled through this channel
    - Collect clipboard content
    - Execute arbitrary commands from C2, up to a maximum buffer size of 300MB
    - Code 102 - Directory listing, Code 107 - upload specific file to /api/upload-file endpoint, Code 108 - Upload immediate children to ldb-server, max file size 25MB


## Expanding the Discovery - Analysis of Similar Samples

I picked up four additional samples from MalwareBazaar, all of which exhibited the same underlying architecture once deobfuscated. We can now take this investigation in two directions - identifying similar malware samples and discovering related infrastructure.

Interestingly, across all five samples examined, local logging was disabled for each module despite the underlying functionality being present.

### HMAC Authentication  

The implant uses a consistent HMAC-SHA256 authentication mechanism across multiple communication routines. In the file-upload module, the HMAC authenticates the original filesystem path and timestamp rather than the contents of the file itself. Combined with the hostname and userkey headers, this provides sufficient metadata to support host-attributed file collection. Whether the server maintains a corresponding inventory cannot be established through static analysis alone.


Two HMAC secret variants were observed:  
- **V1:** `SuperStr0ngSecret@)@^`  
- **V2:** `SuperStr0ngSecret@)@^2026!`  

Both variants were present among samples first submitted to VirusTotal in November 2026. Comparing the configurations of the five samples reveals several noteworthy differences.



| SHA-256 | C2 IP | `u_k` | `t` | HMAC Secret | VT First Submission (UTC) |
|---|---|---:|---:|---|---|
| `d17ff05fbd218d542cae5013c479b1ccddae54c3fadda958d14bc566194379ee` | 144.172.94.202 | 102 | 1 | V1 | 2026-05-15 12:39:45 |
| `5a02afd952537b3606ea61d72aba79142e54b50c4f5820fe999113735f1462c2` | 45.61.145.161 | 101 | 1 | V2 | 2026-11-01 21:06:15 |
| `44fe754a01619e7a354028126a1e339c5995f7ca7a8c7b9fe4975cd966c785e0` | 172.86.73.27 | 103 | 1 | V1 | 2026-11-01 21:08:03 |
| `0a9224c015b2b468dad36d14a71278c8341d6427d2df32697854030b22925c26` | 45.61.145.161 | 109 | 1 | V2 | 2026-11-01 21:08:35 |
| `9656b2ad9e5cb0c79549364ee844cae8c8718a2d367230b626eac0739c8ac1a5` | 144.172.118.166 | 101 | 1 | V2 | 2026-11-01 21:09:06 |

Across the five samples analyzed, we identified four distinct C2 IP addresses, four distinct u_k values and two HMAC secret variants. The t parameter remained constant across all five samples.

We observed both the reuse of individual u_k values across different C2 servers and multiple u_k values associated with the same C2 server. These observations are consistent with previously reported assessments of a multi-tenant architecture, as reported by [Panther Research](https://panther.com/blog/jsonspack-multi-tenant-node.js-rat-%E2%80%94-dprk-supply-chain-campaign) who identified `u_k` and `t` as an operator key and tenant/campaign identifier respectively. The precise operational significance of these identifiers remains unconfirmed. One interesting observation is that Panther's analyzed payload contained `u_k = 301` and `t = 3`, whereas all five samples in our dataset contained `t = 1` and `u_k` values in the 100–199 range. This raises the possibility of a hierarchical numbering convention, although additional samples would be necessary to substantiate this hypothesis.


## Detection Engineering & Developing Hunt Rules


The obvious tool for easy static analysis is YARA (for however long until AI-polymorphic malware takes over). Obfuscator.io foils most of standard YARA - so if you were hoping to see "/api/log" or "powershell" in the original file, you won't. Strings that would ordinarily make useful YARA artifacts may be fragmented, encoded, extracted into string arrays, or reconstructed through decoder functions. Consequently, conventional literal-string matching becomes less effective - for eg. "/a" + "pi/" + "log", or "pow" + "er" + "she" + "ll" - this is designed to specifically defeat standard string searches. 

However, several global identifiers remain consistent across the samples examined. This is consistent with the default configuration of javascript-obfuscator, where renameGlobals is disabled.

That gives us this YARA rule for the obfuscated version:

```py title="Ottercookie JS Yara Hunt Rule"
rule HUNT_JS_OtterCookie_Obfuscated
{
    meta:
        description = "Hunts for obfuscator.io NodeJS OtterCookie-related JavaScript"
        author = "Vishwa Thothathri"
        date = "2026-12-11"
        confidence = "medium"

    strings:
        $config_1 = "const u_s"
        $config_2 = "const l_s"
        $config_3 = "const s_s"
        $config_4 = "const u_k"
        $config_5 = "const Utils"

        $node_1 = "execSync"
        $node_2 = "spawn"
        $node_3 = "require("

    condition:
        filesize > 2560KB and filesize < 5MB and
        all of ($config_*) and
        all of ($node_*)
}
```


This works, but it's suboptimal. The better way to do this, is to have a YARA rule in your pipeline that flags the usage of obfuscator.io, and then runs synchrony on the files that hit that YARA rule in the first check. 

Post synchrony, we can write this YARA rule which is a lot more specific:

```py title="Ottercookie JS Yara Deobfuscated Rule"
rule MAL_JS_OtterCookie_Deobfuscated
{
    meta:
        description = "Identifies deobfuscated OtterCookie-related NodeJS post synchrony"
        author = "Vishwa Thothathri"
        date = "2026-12-11"
        preprocessing = "Synchrony"

    strings:

        $module_1 = "ldbScript"
        $module_2 = "autouploadScript"
        $module_3 = "socketScript"

        $process_2 = "startedAt"
        $process_3 = ".lock"

        $comm_1 = "/api/notify"
        $comm_2 = "/api/upload-file"
        $comm_3 = "socket.io-client"

        $platform_1 = "CryptUnprotectData"
        $platform_2 = "secret-tool"
        $platform_3 = "login.keychain-db"
        $platform_4 = "Get-CimInstance"

        $crypto_1 = "createHmac"
        $crypto_2 = "sha256"

    condition:
        filesize > 100KB and filesize < 200KB and 
        2 of ($module_*) and
        all of ($process_*) and
        2 of ($comm_*) and
        2 of ($platform_*) and
        all of ($crypto_*)
}
```


## The Search for Additional Infrastructure

Now, for the next phase, we can use the different IPs we saw to construct a hunt rule for more Ottercookie C2 servers. 

![Exfil IP Addresses and Campaign Identifier](img/sample_exfil_target_and_id.png)

44fe754a01619e7a354028126a1e339c5995f7ca7a8c7b9fe4975cd966c785e0 - 
    const u_s = 'http://172.86.73.27:8086/upload';
    const l_s = 'http://172.86.73.27:8085/upload';
    const s_s = 'http://172.86.73.27:8087';

9656b2ad9e5cb0c79549364ee844cae8c8718a2d367230b626eac0739c8ac1a5 - 
    const u_s = 'http://144.172.118.166:8086/upload';
    const l_s = 'http://144.172.118.166:8085/upload';
    const s_s = 'http://144.172.118.166:8087';


0a9224c015b2b468dad36d14a71278c8341d6427d2df32697854030b22925c26 - 

    const u_s = 'http://45.61.145.161:8086/upload';
    const l_s = 'http://45.61.145.161:8085/upload';
    const s_s = 'http://45.61.145.161:8087';

d17ff05fbd218d542cae5013c479b1ccddae54c3fadda958d14bc566194379ee - 
    const u_s = 'http://144.172.94.202:8086/upload';
    const l_s = 'http://144.172.94.202:8085/upload';
    const s_s = 'http://144.172.94.202:8087';


5a02afd952537b3606ea61d72aba79142e54b50c4f5820fe999113735f1462c2 - 
    const u_s = 'http://45.61.145.161:8086/upload';
    const l_s = 'http://45.61.145.161:8085/upload';
    const s_s = 'http://45.61.145.161:8087';


```py title="Initial IOCs"
172.86.73.27
144.172.118.166
45.61.145.161
144.172.94.202
```

Modat has a number of useful searches we can use, and I've referenced some of these in my earlier hunt for the same backdoor.

We can use 172.86.73.27 and we see the port 443 TLS Certificate is reused a couple of times, suggesting joint deployment:

```
same_service(port=443 protocol="http" transport="tcp" tls.serial_number=453637660285429374827967536367871676863347829738)
172.86.73.86
172.86.88.23
172.86.90.174
```

We are also able to use the port 8087 murmurhash on the html response, noticing a preference for ASN:14956 and the org:RouterHosting LLC

```
asn=14956 and same_service(port=8087 service="http" transport="tcp" technology="Express" web.html.mmh3=-713974371)
172.86.112.158 
104.194.138.28 
45.61.182.180 
45.61.182.138 
45.61.164.212 
45.61.182.156 
144.172.118.245 
```

The standout for this hunt is FOFA, and here we're going to use two different searches, one based on the 200 OK response from the Express server, and the other based on the 404 Not Found response from the Express Server, which are both of interest to us. 

```
"HTTP/1.1 200 OK Connection: close Content-Length: 2 Access-Control-Allow-Origin: * Content-Type: text/html; charset=utf-8" && asn="14956" && port="8085" 


"HTTP/1.1 404 Not Found Connection: close Content-Length: 139 Access-Control-Allow-Origin: * Content-Type: text/html; charset=utf-8
 X-Powered-By: Express" && asn="14956" && port="8085"
```

Among these, we can filter the high confidence ones as 
1) 2 of the 3 ports matching our criteria from 8085, 8086, 8087
2) 1 port and a known attribution on another OSINT Vendor, eg. Virustotal 

```
fidv2="OonlH3QIFgzRrVY0SjLy3coDcX6wvWu1" && port="8087" && asn="14956"
```

![VT Results for 167.88.172.174](img/vt_result_167_88_172_174.png)


![New IOCs from FOFA/Modat](img/net_new_iocs.png)


There are many ways to find more IOCs, and even the leads I've shown here are far from fully explored - feel free to tease them all the way to the end and uncover more infrastructure.


## Findings and Intelligence Assessment, In Conclusion:

- Multiple samples exhibit consistent modular architecture despite differences in obfuscation. 
- Operational identifiers vary independently of underlying malware functionality. 
- Multiple HMAC secret revisions are present across the examined samples. 
- Preserved global identifiers provide limited hunting opportunities against raw obfuscated JavaScript. 
- Deobfuscation enables more implementation-specific detection. 
- Malware-derived network indicators provide a starting point for discovering potentially related infrastructure. 


## Detection Content

**High Confidence**:  
172.86.126.227  
172.86.83.201  
45.61.164.93  
167.88.172.115  
144.172.86.31  
153.75.89.4  
144.172.64.11  
172.86.125.165  
167.88.172.174  
167.88.172.28  
172.86.125.98  
153.75.94.94  
172.86.73.86  
172.86.88.23  
172.86.90.174  
172.86.112.158  
104.194.138.28  
45.61.182.180  
45.61.182.138  
45.61.164.212  
45.61.182.156  
144.172.118.245    

**Low Confidence**:  
104.194.154.88

