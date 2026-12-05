import paramiko


def connect(host: str, key_path: str, legacy: bool = False) -> paramiko.SSHClient:
    if legacy:
        pkey = paramiko.RSAKey.from_private_key_file(key_path)
    else:
        pkey = paramiko.ECDSAKey.from_private_key_file(key_path)
    client = paramiko.SSHClient()
    client.load_system_host_keys()
    client.set_missing_host_key_policy(paramiko.RejectPolicy())
    client.connect(host, username="backup", pkey=pkey, look_for_keys=False)
    return client
