# xmip-core-authenticate-mysql-native-password

Authenticate by `mysql_native_password`, the login plugin of MariaDB and older MySQL, both sides: the scramble a client answers a server's nonce with, and a far end's claim and check of it. A technology of [xmip-core-authenticate](https://github.com/xmip-io/xmip-core-authenticate).

The computation is the mechanism's own module's (the owner, 2026-12-04: *Each authentication should be in its module aka repo*). `xmip-core-library-mariadb` keeps the protocol's packets: the greeting's nonce, the response the answer travels in, and the switch to another plugin. The MySQL and MariaDB transports bring the presenter into `xmip-service` (`authenticate-mysql-native-password`); the inward side serves the tests' far ends.

- **The answer** (`scramble`) is `SHA1(password) XOR SHA1(nonce + SHA1(SHA1(password)))`, and it is empty for an empty password. The server holds `SHA1(SHA1(password))`, and a listener on the wire learns neither that nor the password.
- **The presenter** (`NativePasswordPresenter`) presents a `password` identity in the plugin's form (`Frame::Plugin`, `mysql_native_password`) through `authenticate::present`: one answer, to the nonce the greeting or a switch issued.
- **The far end** holds each account as MySQL's `mysql.user` does, `SHA1(SHA1(password))` (`held`), and never the password. `proves` recovers `SHA1(password)` from an answer and compares its hash in constant time. `NativeInward` claims a client's answer for the gates through `authenticate::admit`: this mechanism's claim for the user the handshake named, the nonce and the answer its proof. `NativeAuthenticator` is the gate that checks it against the accounts it holds, given as passwords (`insert`) or as hashes (`insert_held`). An unknown user costs the same as a wrong password.
- **The mechanism** (`mechanism()`) is declared here, by the module that implements it: `mysql-native-password`, a shared secret at the transport layer that authenticates.

MySQL turned the plugin off by default in 8.4 and removed it in 9.0. Its successor there is `caching_sha2_password` ([xmip-core-authenticate-caching-sha2-password](https://github.com/xmip-io/xmip-core-authenticate-caching-sha2-password)).

## Verification

The included workflow is manual-only and calls the versioned shared workflow at
`xmip-io/.github@v1`.
