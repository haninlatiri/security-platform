// Corpus contrôlé : positifs et négatifs pour évaluer les règles, pas Juice Shop.
// ruleid: javascript-eval
eval(userInput);
// ok: javascript-eval
JSON.parse(userInput);
// ruleid: javascript-exec
childProcess.exec(userInput);
// ok: javascript-exec
childProcess.execFile('/usr/bin/id', []);
// ruleid: custom-jwt-without-verification
jwt.decode(token);
// ok: custom-jwt-without-verification
jwt.verify(token, publicKey);
// ruleid: custom-tls-verification-disabled
const insecure = {rejectUnauthorized: false};
// ok: custom-tls-verification-disabled
const secure = {rejectUnauthorized: true};
// ruleid: custom-weak-md5
crypto.createHash('md5');
// ok: custom-weak-md5
crypto.createHash('sha256');
