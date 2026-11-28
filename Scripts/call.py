#!/usr/bin/env python3
import sys, re, socket, select, time, uuid
import ue

IP, DOM = ue.IP, ue.DOM

def headers(txt, name):
    return re.findall(r'^%s:\s*(.*?)\s*$' % name, txt, re.I | re.M)

def uris(txt, name):
    out = []
    for v in headers(txt, name):
        out += re.findall(r'<[^>]+>', v)
    return out

def sdp(who, port):
    return ("v=0\r\n" f"o={who} 1 1 IN IP4 {IP}\r\n" "s=-\r\n" f"c=IN IP4 {IP}\r\n" "t=0 0\r\n"
            f"m=audio {port} RTP/AVP 0\r\n" "a=rtpmap:0 PCMU/8000\r\n" "a=sendrecv\r\n")

def branch():
    return "z9hG4bK" + uuid.uuid4().hex[:12]

def reponse(code, reason, req, to_tag, bob_port, body=""):
    lines = [f"SIP/2.0 {code} {reason}"]
    lines += [f"Via: {v}" for v in headers(req, "Via")]
    lines += [f"Record-Route: {r}" for r in headers(req, "Record-Route")]
    to = headers(req, "To")[0]
    if ";tag=" not in to:
        to += f";tag={to_tag}"
    lines += [f"From: {headers(req, 'From')[0]}", f"To: {to}",
              f"Call-ID: {headers(req, 'Call-ID')[0]}", f"CSeq: {headers(req, 'CSeq')[0]}",
              f"Contact: <sip:001010000010002@{IP}:{bob_port}>"]
    if body:
        lines += ["Content-Type: application/sdp", f"Content-Length: {len(body)}"]
    else:
        lines += ["Content-Length: 0"]
    return ("\r\n".join(lines) + "\r\n\r\n" + body).encode()

def reg(name):
    r = ue.register(name)
    if not r:
        sys.exit(f"\n*** {name} : enregistrement refuse, appel impossible")
    return r

def run(sa, okA, sb, okB, callee_arg=None, proxy=None, ports=(5090, 5091), duree=3):
    proxy = proxy or (IP, 5060)
    pa, pb = uris(okA, "P-Associated-URI"), uris(okB, "P-Associated-URI")
    service_route = uris(okA, "Service-Route")
    print("\nP-Associated-URI Alice :", pa)
    print("P-Associated-URI Bob   :", pb)
    print("Service-Route Alice    :", service_route)
    a_uri = (pa[0] if pa else f"<sip:001010000010001@{DOM}>").strip("<>")
    sips = [u for u in pb if u.startswith("<sip:")]
    def user(u):
        return u.strip("<>").split(":", 1)[1].split("@")[0].lstrip("+")
    callee = callee_arg or next((u for u in sips if user(u) == "10002"), sips[0] if sips else f"<sip:001010000010002@{DOM}>")
    callee = callee.strip("<>")
    print(f"Appel : {a_uri}  ->  {callee}\n")

    call_id, ftag, btag = uuid.uuid4().hex, uuid.uuid4().hex[:8], uuid.uuid4().hex[:8]
    body = sdp("alice", 20000)
    inv = [f"INVITE {callee} SIP/2.0", f"Via: SIP/2.0/UDP {IP}:{ports[0]};branch={branch()};rport",
           "Max-Forwards: 70"]
    inv += [f"Route: {r}" for r in service_route]
    inv += [f"From: <{a_uri}>;tag={ftag}", f"To: <{callee}>", f"P-Preferred-Identity: <{a_uri}>",
            f"Call-ID: {call_id}", "CSeq: 1 INVITE", f"Contact: <sip:001010000010001@{IP}:{ports[0]}>",
            "Allow: INVITE,ACK,CANCEL,BYE,OPTIONS", "Content-Type: application/sdp",
            f"Content-Length: {len(body)}"]
    sa.sendto(("\r\n".join(inv) + "\r\n\r\n" + body).encode(), proxy)
    seen = ["INVITE ->"]
    st = {"bye_at": None, "bye_sent": False, "done": False, "dlg": None}
    end = time.time() + 30
    while time.time() < end and not st["done"]:
        rl, _, _ = select.select([sa, sb], [], [], 0.3)
        for s in rl:
            data, addr = s.recvfrom(65535)
            txt = data.decode(errors="replace")
            first = txt.split("\r\n", 1)[0]
            who = "Alice" if s is sa else "Bob"
            print(f"[{who}] <- {first}")
            if s is sb:
                if first.startswith("INVITE"):
                    seen.append("INVITE recu par Bob")
                    sb.sendto(reponse(180, "Ringing", txt, btag, ports[1]), addr)
                    time.sleep(0.5)
                    sb.sendto(reponse(200, "OK", txt, btag, ports[1], sdp("bob", 20002)), addr)
                    seen.append("Bob -> 180, 200")
                elif first.startswith("ACK"):
                    seen.append("ACK recu par Bob")
                elif first.startswith("BYE"):
                    sb.sendto(reponse(200, "OK", txt, btag, ports[1]), addr)
                    seen.append("BYE recu par Bob, 200 envoye")
            else:
                m = re.match(r"SIP/2.0 (\d+)", first)
                if not m:
                    continue
                code, cseq = int(m.group(1)), (headers(txt, "CSeq") or [""])[0]
                if "INVITE" in cseq:
                    if code == 180:
                        seen.append("180 Ringing recu par Alice")
                    elif code == 200:
                        seen.append("200 OK (INVITE) recu par Alice")
                        remote = uris(txt, "Contact")[0].strip("<>")
                        route = list(reversed(uris(txt, "Record-Route")))
                        st["dlg"] = (remote, route, headers(txt, "To")[0])
                        sa.sendto(inreq(st["dlg"], "ACK", 1, a_uri, ftag, call_id, ports[0]), proxy)
                        seen.append("ACK envoye")
                        st["bye_at"] = time.time() + duree
                    elif code >= 300:
                        print("\n*** Refus de l'INVITE :\n" + txt)
                        st["done"] = True
                elif "BYE" in cseq and code == 200:
                    seen.append("200 OK (BYE) recu par Alice")
                    st["done"] = True
        if st["bye_at"] and not st["bye_sent"] and time.time() >= st["bye_at"]:
            sa.sendto(inreq(st["dlg"], "BYE", 2, a_uri, ftag, call_id, ports[0]), proxy)
            seen.append("BYE envoye")
            st["bye_sent"] = True
    print("\n=== Deroulement ===")
    for x in seen:
        print(" ", x)
    ok = "200 OK (BYE) recu par Alice" in seen
    print("\nAPPEL COMPLET REUSSI" if ok else "\nAppel incomplet : voir les messages ci-dessus")
    return ok

def inreq(dlg, method, cseq, a_uri, ftag, call_id, port):
    remote, route, to = dlg
    lines = [f"{method} {remote} SIP/2.0", f"Via: SIP/2.0/UDP {IP}:{port};branch={branch()};rport",
             "Max-Forwards: 70"]
    lines += [f"Route: {r}" for r in route]
    lines += [f"From: <{a_uri}>;tag={ftag}", f"To: {to}", f"Call-ID: {call_id}",
              f"CSeq: {cseq} {method}", "Content-Length: 0"]
    return ("\r\n".join(lines) + "\r\n\r\n").encode()

if __name__ == "__main__":
    sa, okA = reg("alice")
    sb, okB = reg("bob")
    run(sa, okA, sb, okB, sys.argv[1] if len(sys.argv) > 1 else None)
