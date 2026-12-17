import sys
sys.path.insert(0, '.')
from kaizercap.gui.app import KaizerCapApp
import time

app = KaizerCapApp()
app.update_idletasks()
app.update()

info = app.session.autodetect()
print(f'Interface: {info.name} {info.ip} gw={info.gateway}')

app.session.scan_hosts(resolve=False)
time.sleep(3)

hosts = app.session.table.all()
targets = [(h.ip, h.mac) for h in hosts if h.mac and not h.is_self and not h.is_gateway]
print(f'Targets: {len(targets)}')

if targets:
    target_ip, target_mac = targets[0]
    print(f'Target: {target_ip} {target_mac}')
    ok, msg = app.session.start_mitm(target_ips=[target_ip], fullduplex=True)
    print(f'MITM: {ok} {msg}')
    
    time.sleep(4)
    
    cap = app.session.capture
    print(f'Capture mode: {cap._mode}')
    print(f'Capture native: {cap._native is not None}')
    if cap._native:
        print(f'Native device: {cap._native._device}')
        print(f'Native packets: {cap._native.stats.packets}')
        print(f'Native bytes: {cap._native.stats.bytes}')
    
    # Check forwarder stats
    fwd = app.session.forwarder.describe()
    print(f'Forwarder stats: {fwd["stats"]}')
    
    app.session.stop_mitm()

app.shutdown()