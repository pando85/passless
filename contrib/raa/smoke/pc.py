#!/usr/bin/python3
"""The user's side of contrib/raa/smoke-sync.sh, in the container of pc.Dockerfile.

  pc serve                     the desktop: a session bus with a notification server that only writes to
                               /run/pc/desktop.log, as the systemd-run of pc.Dockerfile does with pages,
                               and the security key that passless makes (see uhid.c)
  pc register|signin URL USER  use that key at the relying party of smoke/rp.js
  pc list                      the passkeys in it, as JSON
  pc rename|delete ID [NAME]
"""
import json
import os
import socket
import ssl
import struct
import subprocess
import sys
import threading
import urllib.request

RUN = "/run/pc"


def desktop():
    import dbus.service
    from dbus.mainloop.glib import DBusGMainLoop
    from gi.repository import GLib

    log = open(f"{RUN}/desktop.log", "a", buffering=1)

    class Notifications(dbus.service.Object):
        NAME = "org.freedesktop.Notifications"
        count = 0

        @dbus.service.method(NAME, "susssasa{sv}i", "u")
        def Notify(self, app, replaces, icon, summary, body, actions, hints, timeout):
            self.count += 1
            print(json.dumps({"id": self.count, "summary": summary, "text": body, "actions": actions}), file=log)
            return dbus.UInt32(self.count)

        @dbus.service.method(NAME, "", "as")
        def GetCapabilities(self):
            return ["actions", "body"]

        @dbus.service.method(NAME, "", "ssss")
        def GetServerInformation(self):
            return ("pc", "passless", "1", "1.2")

        @dbus.service.method(NAME, "u")
        def CloseNotification(self, number):
            print(json.dumps({"closed": number}), file=log)
            self.NotificationClosed(number, 3)

        @dbus.service.signal(NAME, "uu")
        def NotificationClosed(self, number, reason):
            pass

        @dbus.service.signal(NAME, "us")
        def ActionInvoked(self, number, action):
            pass

        @dbus.service.method("test.Desktop", "us")
        def Click(self, number, action):
            self.ActionInvoked(number, action)

    DBusGMainLoop(set_as_default=True)
    bus = dbus.SessionBus()
    name = dbus.service.BusName(Notifications.NAME, bus)
    notifications = Notifications(bus, "/org/freedesktop/Notifications")
    GLib.MainLoop().run()
    return name, notifications


class Key:
    """What the kernel does between /dev/uhid and a browser (linux/uhid.h)."""

    START, OUTPUT, CREATE2, INPUT2 = 2, 6, 11, 12

    def __init__(self):
        self.device = None

    def listen(self):
        server = listener("uhid", socket.SOCK_SEQPACKET)
        while True:
            device, _ = server.accept()
            assert struct.unpack_from("I", device.recv(8192))[0] == self.CREATE2
            device.send(struct.pack("I", self.START) + bytes(16))
            device.settimeout(60)
            self.device = device

    def write_packet(self, data):
        self.device.send(struct.pack("=I4096sHB", self.OUTPUT, b"\0" + data, len(data) + 1, 1))

    def read_packet(self):
        while True:
            event = self.device.recv(8192)
            if not event:
                raise OSError("passless is gone")
            kind, size = struct.unpack_from("=IH", event)
            if kind == self.INPUT2:
                return event[6:6 + size]

    def close(self):
        pass


def listener(name, kind):
    path = f"{RUN}/{name}"
    if os.path.exists(path):
        os.remove(path)
    server = socket.socket(socket.AF_UNIX, kind)
    server.bind(path)
    server.listen()
    return server


def post(url, body):
    request = urllib.request.Request(url, json.dumps(body).encode(), {"content-type": "application/json"})
    # The certificate of the relying party is a test's.
    with urllib.request.urlopen(request, context=ssl._create_unverified_context()) as answer:
        return json.load(answer)


def ceremony(client, action, url, user):
    from fido2.utils import websafe_decode, websafe_encode

    def ask(path):
        options = post(f"{url}/api/{path}/options", {"username": user, "userVerification": "required"})
        # python3-fido2 0.9 does not know them; the site also sends `requireResidentKey`.
        options.pop("hints", None)
        options.get("authenticatorSelection", {}).pop("residentKey", None)
        in_base64 = [(options, "challenge"), (options.get("user", {}), "id")]
        in_base64 += [(one, "id") for name in ("allowCredentials", "excludeCredentials") for one in options.get(name, [])]
        for where, name in in_base64:
            if name in where:
                where[name] = websafe_decode(where[name])
        return options

    if action == "register":
        made = client.make_credential(ask("register"))
        ident = made.attestation_object.auth_data.credential_data.credential_id
        response = {"attestationObject": made.attestation_object.with_string_keys(), "clientDataJSON": made.client_data}
        path = "register"
    else:
        made = client.get_assertion(ask("auth")).get_response(0)
        ident = made.credential_id
        response = {"authenticatorData": made.authenticator_data, "clientDataJSON": made.client_data,
                    "signature": made.signature}
        path = "auth"
    response = {name: websafe_encode(bytes(value)) for name, value in response.items()}
    ident = websafe_encode(ident)
    result = post(f"{url}/api/{path}/verify", {"response": {
        "id": ident, "rawId": ident, "type": "public-key", "clientExtensionResults": {}, "response": response}})
    if not result["ok"]:
        raise ValueError(result["error"])
    return {"id": ident, "counter": result["counter"]}


def use(key, action, *arguments):
    from fido2.client import Fido2Client
    from fido2.ctap2 import ClientPin, CredentialManagement, Ctap2
    from fido2.hid import CtapHidDevice
    from fido2.hid.base import HidDescriptor
    from fido2.utils import websafe_decode, websafe_encode

    device = CtapHidDevice(HidDescriptor("pc", 0, 0, 64, 64), key)
    if action in ("register", "signin"):
        return ceremony(Fido2Client(device, arguments[0]), action, *arguments)
    ctap = Ctap2(device)
    pin = ClientPin(ctap)
    token = pin.get_uv_token(ClientPin.PERMISSION.CREDENTIAL_MGMT)
    management = CredentialManagement(ctap, pin.protocol, token)
    found = {}
    if management.get_metadata()[CredentialManagement.RESULT.EXISTING_CRED_COUNT]:
        for site in management.enumerate_rps():
            name = site[CredentialManagement.RESULT.RP]["id"]
            for one in management.enumerate_creds(site[CredentialManagement.RESULT.RP_ID_HASH]):
                ident = one[CredentialManagement.RESULT.CREDENTIAL_ID]
                found[websafe_encode(ident["id"])] = (name, ident, one[CredentialManagement.RESULT.USER])
    if action == "list":
        return {ident: {"site": site, "name": user["name"]} for ident, (site, _, user) in found.items()}
    _, ident, user = found[arguments[0]]
    if action == "rename":
        management.update_user_info(ident, {**user, "name": arguments[1]})
    else:
        assert action == "delete"
        management.delete_cred(ident)
    return {}


def commands(key):
    server = listener("commands", socket.SOCK_STREAM)
    while True:
        connection, _ = server.accept()
        with connection:
            try:
                answer = {"result": use(key, *json.loads(connection.recv(8192)))}
            except Exception as e:  # pylint: disable=broad-except
                answer = {"error": f"{type(e).__name__}: {e}"}
            connection.sendall(json.dumps(answer).encode())


def main():
    if sys.argv[1:] == ["serve"]:
        subprocess.run(["dbus-daemon", "--session", "--fork", f"--address=unix:path={RUN}/bus"], check=True)
        key = Key()
        for work in (key.listen, lambda: commands(key)):
            threading.Thread(target=work, daemon=True).start()
        desktop()
    with socket.socket(socket.AF_UNIX) as connection:
        connection.connect(f"{RUN}/commands")
        connection.sendall(json.dumps(sys.argv[1:]).encode())
        connection.shutdown(socket.SHUT_WR)
        answer = json.loads(b"".join(iter(lambda: connection.recv(8192), b"")))
    if "error" in answer:
        sys.exit(answer["error"])
    print(json.dumps(answer["result"]))


main()
