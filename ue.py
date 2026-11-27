#!/usr/bin/env python3
import socket, re, base64, hashlib, uuid, sys, subprocess
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

IP = subprocess.check_output(["hostname", "-I"]).split()[0].decode()
DOM = "ims.mnc001.mcc001.3gppnetwork.org"
USERS = {
    "alice": ("001010000010001", "5BAD8598D1F631E3ED76F9333B8AA26F", "BA5205DDC6FCA1DF6B83A1CC69859514", 5090),
    "bob":   ("001010000010002", "465B5CE8B199B49FAA5F0A2EE238A6BC", "E8ED289DEBA952E4283B54E88E6183CA", 5091),
}

def aes(k, b):
    e = Cipher(algorithms.AES(k), modes.ECB()).encryptor()
    return e.update(b) + e.finalize()

def xor(a, b):
    return bytes(x ^ y for x, y in zip(a, b))

def milenage(k, opc, rand):
    temp = aes(k, xor(rand, opc))
    def out(r, c):
        x = xor(temp, opc)
        x = x[r:] + x[:r]
        return xor(aes(k, xor(x, bytes(15) + bytes([c]))), opc)
    o2 = out(0, 1)
    return o2[8:16], o2[0:6], out(4, 2), out(8, 4)

def md5(s):
    if isinstance(s, str):
        s = s.encode()
    return hashlib.md5(s).hexdigest()

def recv_final(s):
    while True:
        data, _ = s.recvfrom(65535)
        txt = data.decode(errors="replace")
        first = txt.split("\r\n", 1)[0]
        if first.startswith("SIP/2.0"):
            code = int(first.split()[1])
            if code >= 200:
                return code, txt
            print("<-", first)

def register(name):
    imsi, ki, opc, port = USERS[name]
    ki, opc = bytes.fromhex(ki), bytes.fromhex(opc)
    impi = f"{imsi}@{DOM}"
    impu = f"sip:{impi}"
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind((IP, port))
    s.settimeout(8)
    callid, tag = uuid.uuid4().hex, uuid.uuid4().hex[:8]

    def msg(cseq, auth):
        return (f"REGISTER sip:{DOM} SIP/2.0\r\n"
                f"Via: SIP/2.0/UDP {IP}:{port};branch=z9hG4bK{uuid.uuid4().hex[:12]};rport\r\n"
                "Max-Forwards: 70\r\n"
                f"From: <{impu}>;tag={tag}\r\nTo: <{impu}>\r\n"
                f"Call-ID: {callid}\r\nCSeq: {cseq} REGISTER\r\n"
                f"Contact: <sip:{imsi}@{IP}:{port}>;expires=600\r\n"
                "Supported: path\r\nAllow: INVITE,ACK,CANCEL,BYE,OPTIONS\r\n"
                f"Authorization: {auth}\r\nExpires: 600\r\nContent-Length: 0\r\n\r\n").encode()

    auth1 = f'Digest username="{impi}",realm="{DOM}",nonce="",uri="sip:{DOM}",response=""'
    s.sendto(msg(1, auth1), (IP, 5060))
    print(f"[{name}] REGISTER 1 envoye depuis {IP}:{port}")
    code, txt = recv_final(s)
    print(f"[{name}] reponse : {code}")
    if code != 401:
        print(txt); return None
    nonce = re.search(r'nonce="([^"]+)"', txt).group(1)
    realm = re.search(r'realm="([^"]+)"', txt).group(1)
    raw = base64.b64decode(nonce)
    rand, autn = raw[:16], raw[16:32]
    res, ak, ck, ik = milenage(ki, opc, rand)
    print(f"[{name}] RAND={rand.hex()}  RES={res.hex()}")
    cnonce = uuid.uuid4().hex[:16]
    ha1 = md5(f"{impi}:{realm}:".encode() + res)
    ha2 = md5(f"REGISTER:sip:{DOM}")
    resp = md5(f"{ha1}:{nonce}:00000001:{cnonce}:auth:{ha2}")
    auth2 = (f'Digest username="{impi}",realm="{realm}",nonce="{nonce}",uri="sip:{DOM}",'
             f'response="{resp}",algorithm=AKAv1-MD5,cnonce="{cnonce}",qop=auth,nc=00000001,'
             'integrity-protected="no"')
    s.sendto(msg(2, auth2), (IP, 5060))
    print(f"[{name}] REGISTER 2 envoye")
    code, txt = recv_final(s)
    print(f"[{name}] reponse : {code}")
    print(txt)
    return s, txt
if __name__ == "__main__":
    register(sys.argv[1] if len(sys.argv) > 1 else "alice")
