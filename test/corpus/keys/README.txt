This folder is for PUBLIC material only.

Never commit id_rsa, id_ed25519, *.key or any file whose first line is a
"BEGIN ... PRIVATE KEY" header. The pre-commit hook rejects them.

To make a new deploy key:   ssh-keygen -t ed25519 -C deploy
To check a fingerprint:     ssh-keygen -lf key.pub
