const { Client } = require('ssh2');
const { readFileSync } = require('fs');
const os = require('os');

const conn = new Client();
conn
  .on('ready', () => {
    conn.exec('sudo systemctl restart app', (err, stream) => {
      if (err) throw err;
      stream.on('close', () => conn.end()).pipe(process.stdout);
    });
  })
  .connect({
    host: process.env.DEPLOY_HOST,
    port: 22,
    username: 'deploy',
    privateKey: readFileSync(`${os.homedir()}/.ssh/id_ed25519`),
    algorithms: {
      kex: ['curve25519-sha256', 'curve25519-sha256@libssh.org'],
      cipher: ['aes256-gcm@openssh.com'],
      serverHostKey: ['ssh-ed25519'],
    },
  });
