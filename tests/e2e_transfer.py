"""Real-process BitTorrent tests. No public trackers or downloaded test data.

Run after cargo build: python3 tests/e2e_transfer.py [path/to/rustorrent]
The independent peer fixture speaks the wire protocol using Python's standard library.
"""
from contextlib import ExitStack, suppress
import hashlib
import http.client
import json
import os
from pathlib import Path
import socket
import struct
import subprocess
import sys
import tempfile
import time
import unittest
import threading
import socketserver
import re
from urllib.parse import urlencode

BINARY = str(Path(sys.argv.pop(1) if len(sys.argv) > 1 else 'target/debug/rustorrent').resolve())
PIECE = 32768
PAYLOAD = bytes((i * 31 + i // 13) % 256 for i in range(PIECE * 4 + 123))


def bencode(value):
    if isinstance(value, int):
        return b'i' + str(value).encode() + b'e'
    if isinstance(value, bytes):
        return str(len(value)).encode() + b':' + value
    if isinstance(value, list):
        return b'l' + b''.join(map(bencode, value)) + b'e'
    return b'd' + b''.join(bencode(k) + bencode(v) for k, v in sorted(value.items())) + b'e'


def make_torrent(name=b'fixture.bin', multi=False, private=True):
    info = {b'name': name, b'piece length': PIECE, b'private': 1 if private else 0,
            b'pieces': b''.join(hashlib.sha1(PAYLOAD[i:i+PIECE]).digest() for i in range(0, len(PAYLOAD), PIECE))}
    if multi:
        info[b'files'] = [{b'length': PIECE * 2, b'path': [b'first.bin']},
                          {b'length': len(PAYLOAD) - PIECE * 2, b'path': [b'second.bin']}]
    else:
        info[b'length'] = len(PAYLOAD)
    encoded = bencode(info)
    return bencode({b'info': info}), hashlib.sha1(encoded).digest(), encoded


def free_port():
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        return sock.getsockname()[1]


def wait_for(callback, seconds=15):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        try:
            result = callback()
            if result:
                return result
        except (OSError, http.client.HTTPException, KeyError, IndexError):
            pass
        time.sleep(.05)
    raise AssertionError('timed out waiting for application state')


def read_exact(sock, size):
    output = bytearray()
    while len(output) < size:
        chunk = sock.recv(size - len(output))
        if not chunk:
            raise EOFError('peer closed connection')
        output.extend(chunk)
    return bytes(output)


def message(sock):
    size, = struct.unpack('!I', read_exact(sock, 4))
    if size > 2 * 1024 * 1024:
        raise AssertionError('unbounded wire message')
    return read_exact(sock, size)


def send(sock, kind, payload=b''):
    sock.sendall(struct.pack('!IB', len(payload) + 1, kind) + payload)


def next_block_request(sock):
    while True:
        msg = message(sock)
        if msg[:1] == b'\x06':
            return struct.unpack('!III', msg[1:])


class App:
    def __init__(self, root):
        self.root = Path(root)
        self.ui = free_port()
        self.port = free_port()
        self.log = open(self.root / 'process.log', 'ab', buffering=0)
        self.process = None

    def start(self, extra=None, utp=False):
        self.process = subprocess.Popen([BINARY, '--ui', '--ui-addr', f'127.0.0.1:{self.ui}',
            '--port', str(self.port), '--no-port-mapping'] + ([] if utp else ['--no-utp']) + [
            '--max-peers', '4', '--max-peers-torrent', '2', '--download-dir', str(self.root)] + (extra or []),
            stdout=self.log, stderr=self.log)
        wait_for(lambda: self.get('/status'))

    def stop(self):
        if self.process and self.process.poll() is None:
            self.process.terminate()
            try:
                self.process.wait(15)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait(5)
                raise AssertionError('application did not shut down within 15 seconds')

    def request(self, method, path, body=None, headers=None):
        conn = http.client.HTTPConnection('127.0.0.1', self.ui, timeout=5)
        try:
            conn.request(method, path, body, headers or {})
            response = conn.getresponse()
            data = response.read()
            return response.status, json.loads(data)
        finally:
            conn.close()

    def get(self, path):
        status, data = self.request('GET', path)
        assert status == 200, (status, data)
        return data

    def post(self, path, body=b'', content_type='application/x-www-form-urlencoded', expected=200):
        token = self.get('/api-token')['token']
        status, data = self.request('POST', path, body, {'Origin': f'http://127.0.0.1:{self.ui}',
            'X-Rustorrent-Token': token, 'Content-Type': content_type})
        assert status == expected, (status, data)
        return data

    def add(self, torrent, **options):
        result = self.post('/add-torrent?' + urlencode(options), torrent, 'application/x-bittorrent')
        tid = result['torrent_id']
        wait_for(lambda: self.torrent(tid)['status'] not in ('queued', 'loading', 'allocating', 'checking', ''))
        return tid

    def torrent(self, tid):
        return next(t for t in self.get('/status')['torrents'] if t['id'] == tid)

    def peer(self, info_hash):
        sock = socket.create_connection(('127.0.0.1', self.port), timeout=5)
        sock.settimeout(5)
        sock.sendall(b'\x13BitTorrent protocol' + b'\0'*5 + b'\x10\0\0' + info_hash + b'-PY0001-' + os.urandom(12))
        reply = read_exact(sock, 68)
        assert reply[28:48] == info_hash
        return sock


class TransferTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='rustorrent-e2e-')
        self.app = App(self.temp.name)
        self.app.start()

    def tearDown(self):
        try:
            self.app.stop()
        finally:
            self.app.log.close()
            if os.environ.get('RUSTORRENT_E2E_LOG'):
                print((self.app.root / 'process.log').read_text(errors='replace')[-16000:])
            self.temp.cleanup()

    def download(self, tid, info_hash, allowed=None):
        with self.app.peer(info_hash) as sock:
            send(sock, 5, b'\xf8')
            send(sock, 1)
            deadline = time.monotonic() + 15
            while time.monotonic() < deadline:
                msg = message(sock)
                if msg and msg[0] == 6:
                    index, begin, size = struct.unpack('!III', msg[1:])
                    if allowed is not None:
                        self.assertIn(index, allowed, 'requested a deselected file')
                    offset = index * PIECE + begin
                    send(sock, 7, struct.pack('!II', index, begin) + PAYLOAD[offset:offset+size])
                if self.app.torrent(tid)['percent'] == 10000:
                    return
            self.fail('incoming seeder did not complete the download')

    def test_download_restart_metadata_upload_and_remove(self):
        torrent, info_hash, metadata = make_torrent()
        tid = self.app.add(torrent)
        self.download(tid, info_hash)
        self.assertEqual((self.app.root / 'fixture.bin').read_bytes(), PAYLOAD)
        self.app.stop()
        self.app.start()
        restored = wait_for(lambda: next((t for t in self.app.get('/status')['torrents'] if t['percent'] == 10000), None))
        tid = restored['id']
        with self.app.peer(info_hash) as sock:
            # Deliberately choose an ID different from Rustorrent's advertised ID 1.
            send(sock, 20, b'\0' + bencode({b'm': {b'ut_metadata': 7}}))
            send(sock, 20, b'\x01' + bencode({b'msg_type': 0, b'piece': 0}))
            metadata_seen = False
            unchoked = False
            send(sock, 2)
            deadline = time.monotonic() + 10
            while time.monotonic() < deadline and not (metadata_seen and unchoked):
                msg = message(sock)
                if msg[:2] == b'\x14\x07':
                    self.assertTrue(msg.endswith(metadata))
                    metadata_seen = True
                if msg == b'\x01':
                    unchoked = True
            self.assertTrue(metadata_seen, 'magnet metadata not served with peer extension ID')
            self.assertTrue(unchoked, 'interested leecher not unchoked')
            send(sock, 6, struct.pack('!III', 0, 0, 16384))
            msg = message(sock)
            while not msg or msg[0] != 7:
                msg = message(sock)
            self.assertEqual(msg[9:], PAYLOAD[:16384])
        wait_for(lambda: self.app.torrent(tid)['uploaded_bytes'] >= 16384)
        self.app.post(f'/torrent/delete?id={tid}&data=0')
        wait_for(lambda: not self.app.get('/status')['torrents'])
        self.assertEqual((self.app.root / 'fixture.bin').read_bytes(), PAYLOAD)

    def test_seed_stays_connected_to_other_seeds(self):
        """Seeds pass on the addresses of their peers through PEX. A seed that
        hung up on other seeds, as libtorrent does, stopped being passed on
        and uploaded far less, so Rustorrent keeps such connections."""
        torrent, info_hash, _ = make_torrent(private=False)
        tid = self.app.add(torrent)
        self.download(tid, info_hash)
        with self.app.peer(info_hash) as sock:
            send(sock, 20, b'\0' + bencode({b'm': {b'ut_pex': 3}}))
            send(sock, 5, b'\xf8')  # every piece: this peer is a seed too
            handshake = None
            deadline = time.monotonic() + 6
            while time.monotonic() < deadline:
                try:
                    msg = message(sock)
                except socket.timeout:
                    continue
                except (EOFError, ConnectionError):
                    self.fail('a seed hung up on another seed')
                if msg[:2] == b'\x14\x00':
                    handshake = msg
            self.assertIsNotNone(handshake, 'no extension handshake')
            self.assertNotIn(b'upload_only', handshake)

    def test_start_paused_and_file_selection_are_atomic(self):
        torrent, info_hash, _ = make_torrent(b'collection', multi=True)
        tid = self.app.add(torrent, paused=1, skip=1)
        self.assertTrue(self.app.torrent(tid)['paused'])
        self.assertEqual(self.app.torrent(tid)['files'][1]['priority'], 0)
        with self.app.peer(info_hash) as sock:
            send(sock, 5, b'\xf8')
            send(sock, 1)
            sock.settimeout(.8)
            try:
                while True:
                    msg = message(sock)
                    self.assertFalse(msg and msg[0] == 6, 'download request sent while paused')
            except socket.timeout:
                pass
        self.app.post(f'/torrent/resume?id={tid}')
        self.download(tid, info_hash, allowed={0, 1})
        self.assertEqual((self.app.root / 'collection' / 'first.bin').read_bytes(), PAYLOAD[:PIECE*2])
        self.app.post(f'/torrent/delete?id={tid}&data=1')
        wait_for(lambda: not self.app.get('/status')['torrents'])
        self.assertFalse((self.app.root / 'collection' / 'first.bin').exists())

    def test_invalid_add_is_rejected_before_queueing(self):
        self.app.post('/add-torrent', b'not a torrent', 'application/x-bittorrent', expected=400)
        self.app.post('/add-magnet', b'magnet=not-a-magnet', expected=400)
        torrent, _, _ = make_torrent()
        self.app.post('/add-torrent?skip=99', torrent, 'application/x-bittorrent', expected=409)
        self.assertFalse(self.app.get('/status')['torrents'])

    def test_crash_during_transfer_rechecks_and_resumes(self):
        torrent, info_hash, _ = make_torrent()
        tid = self.app.add(torrent)
        with self.app.peer(info_hash) as sock:
            send(sock, 5, b'\xf8')
            send(sock, 1)
            while self.app.torrent(tid)['completed_bytes'] < PIECE:
                msg = message(sock)
                if msg and msg[0] == 6:
                    index, begin, size = struct.unpack('!III', msg[1:])
                    offset = index * PIECE + begin
                    send(sock, 7, struct.pack('!II', index, begin) + PAYLOAD[offset:offset+size])
            self.app.process.kill()
            self.app.process.wait(5)
        self.app.start()
        restored = wait_for(lambda: next((t for t in self.app.get('/status')['torrents'] if t['files']), None))
        self.assertGreaterEqual(restored['completed_bytes'], PIECE)
        self.download(restored['id'], info_hash)
        self.assertEqual((self.app.root / 'fixture.bin').read_bytes(), PAYLOAD)

    def test_corrupt_peer_data_is_not_marked_complete(self):
        torrent, info_hash, _ = make_torrent()
        tid = self.app.add(torrent)
        with self.app.peer(info_hash) as sock:
            send(sock, 5, b'\xf8')
            send(sock, 1)
            try:
                for _ in range(30):
                    msg = message(sock)
                    if msg and msg[0] == 6:
                        index, begin, size = struct.unpack('!III', msg[1:])
                        send(sock, 7, struct.pack('!II', index, begin) + bytes([123])*size)
            except (EOFError, BrokenPipeError, ConnectionResetError):
                pass
        self.assertEqual(self.app.torrent(tid)['completed_bytes'], 0)
        self.download(tid, info_hash)
        self.assertEqual((self.app.root / 'fixture.bin').read_bytes(), PAYLOAD)

    def test_preallocation_does_not_truncate_larger_existing_file(self):
        sentinel = b'user file must survive' * 12000
        path = self.app.root / 'fixture.bin'
        path.write_bytes(sentinel)
        torrent, _, _ = make_torrent()
        result = self.app.post('/add-torrent?prealloc=1', torrent, 'application/x-bittorrent')
        wait_for(lambda: self.app.torrent(result['torrent_id'])['status'] == 'error')
        self.assertEqual(path.read_bytes(), sentinel)

    def test_cli_preallocation_applies_to_the_matching_restored_torrent(self):
        torrent, info_hash, _ = make_torrent()
        other, other_hash, _ = make_torrent(name=b'other.bin')
        self.app.add(torrent)
        self.app.add(other)
        self.app.stop()
        magnet = f'magnet:?xt=urn:btih:{info_hash.hex()}'
        self.app.start(['--preallocate', '--magnet', magnet])
        expected_hashes = {info_hash.hex(), other_hash.hex()}

        def restored_torrents():
            items = self.app.get('/status')['torrents']
            return items if expected_hashes <= {item['info_hash'] for item in items} else None

        items = wait_for(restored_torrents)
        by_hash = {item['info_hash']: item for item in items}
        wait_for(lambda: (self.app.root / 'fixture.bin').stat().st_size == len(PAYLOAD))
        self.assertEqual(len(items), 2)
        self.assertTrue(by_hash[info_hash.hex()]['preallocate'])
        self.assertFalse(by_hash[other_hash.hex()]['preallocate'])

    def test_large_sequential_piece_is_shared_and_survives_disconnect(self):
        self.app.stop()
        self.app.start(['--sequential', '--max-peers', '8', '--max-peers-torrent', '8'])
        length = 16 * 1024 * 1024
        payload = PAYLOAD * (length // len(PAYLOAD)) + PAYLOAD[:length % len(PAYLOAD)]
        info = {b'name': b'large.bin', b'length': length, b'piece length': length,
                b'pieces': hashlib.sha1(payload).digest(), b'private': 1}
        info_hash = hashlib.sha1(bencode(info)).digest()
        tid = self.app.add(bencode({b'info': info}))

        def send_block(sock, request):
            index, begin, size = request
            self.assertEqual(index, 0)
            send(sock, 7, struct.pack('!II', index, begin) + payload[begin:begin + size])

        with ExitStack() as stack:
            first = stack.enter_context(self.app.peer(info_hash))
            send(first, 5, b'\x80')
            send(first, 1)
            first_request = next_block_request(first)
            send_block(first, first_request)
            wait_for(lambda: self.app.torrent(tid)['downloaded_bytes'] >= first_request[2])

            peers = []
            for _ in range(5):
                sock = stack.enter_context(self.app.peer(info_hash))
                send(sock, 5, b'\x80')
                send(sock, 1)
                peers.append((sock, next_block_request(sock)))
            first.close()
            seen = {first_request[1]}

            def serve(sock, request):
                try:
                    while not done.is_set():
                        with lock:
                            self.assertNotIn(request[1], seen)
                            seen.add(request[1])
                        send_block(sock, request)
                        request = next_block_request(sock)
                except (EOFError, OSError):
                    pass
                except Exception as error:
                    errors.append(error)

            lock, done, errors = threading.Lock(), threading.Event(), []
            threads = [threading.Thread(target=serve, args=peer, daemon=True) for peer in peers]
            for thread in threads:
                thread.start()
            try:
                wait_for(lambda: self.app.torrent(tid)['percent'] == 10000)
            finally:
                done.set()
                for sock, _ in peers:
                    with suppress(OSError):
                        sock.shutdown(socket.SHUT_RDWR)
                for thread in threads:
                    thread.join()
            self.assertEqual(errors, [])
            self.assertEqual(len(seen), length // 16384)
        self.assertEqual((self.app.root / 'large.bin').read_bytes(), payload)

    def test_large_sequential_transfer_requests_pieces_from_disjoint_peers(self):
        self.app.stop()
        self.app.start(['--sequential', '--max-peers', '8', '--max-peers-torrent', '8'])
        length = 16 * 1024 * 1024
        payload = bytes([17]) * length
        info = {b'name': b'disjoint.bin', b'length': 8 * length, b'piece length': length,
                b'pieces': hashlib.sha1(payload).digest() * 8, b'private': 1}
        info_hash = hashlib.sha1(bencode(info)).digest()
        tid = self.app.add(bencode({b'info': info}))

        with ExitStack() as stack:
            for index in range(4):
                stalled = stack.enter_context(self.app.peer(info_hash))
                send(stalled, 5, bytes([0x80 >> index]))
                send(stalled, 1)
                self.assertEqual(next_block_request(stalled)[0], index)

            fast = stack.enter_context(self.app.peer(info_hash))
            send(fast, 5, b'\x01')
            send(fast, 1)
            for _ in range(length // 16384):
                index, begin, size = next_block_request(fast)
                self.assertEqual(index, 7)
                send(fast, 7, struct.pack('!II', index, begin) + payload[begin:begin + size])
            wait_for(lambda: self.app.torrent(tid)['completed_bytes'] == length)
        with (self.app.root / 'disjoint.bin').open('rb') as data:
            data.seek(7 * length)
            self.assertEqual(data.read(), payload)

    def test_two_large_torrents_under_churn_stalls_and_corrupt_blocks_make_progress(self):
        self.app.stop()
        self.app.start(['--max-active', '2', '--max-peers', '16', '--max-peers-torrent', '8'])
        piece_len = 2 * 1024 * 1024
        good_a = [bytes([0x10 + i]) * piece_len for i in range(4)]
        good_b = [bytes([0x50 + i]) * piece_len for i in range(4)]
        info_a = {
            b'name': b'pressure-a.bin',
            b'length': 4 * piece_len,
            b'piece length': piece_len,
            b'pieces': b''.join(hashlib.sha1(p).digest() for p in good_a),
            b'private': 1,
        }
        info_b = {
            b'name': b'pressure-b.bin',
            b'length': 4 * piece_len,
            b'piece length': piece_len,
            b'pieces': b''.join(hashlib.sha1(p).digest() for p in good_b),
            b'private': 1,
        }
        hash_a = hashlib.sha1(bencode(info_a)).digest()
        hash_b = hashlib.sha1(bencode(info_b)).digest()
        tid_a = self.app.add(bencode({b'info': info_a}))
        tid_b = self.app.add(bencode({b'info': info_b}))

        with ExitStack() as stack:
            # Torrent A: 2 peers open pieces 0 and 1, stall/choke and disconnect.
            for idx in (0, 1):
                churn = stack.enter_context(self.app.peer(hash_a))
                send(churn, 5, bytes([0x80 >> idx]))
                send(churn, 1)
                self.assertEqual(next_block_request(churn)[0], idx)
                send(churn, 0)  # choke before sending any data
                churn.close()

            # Torrent A: corrupt peer delivers bad data for piece 2; must be rejected.
            corrupt = stack.enter_context(self.app.peer(hash_a))
            send(corrupt, 5, b'\x20')
            send(corrupt, 1)
            for _ in range(piece_len // 16384):
                index, begin, size = next_block_request(corrupt)
                self.assertEqual(index, 2)
                send(corrupt, 7, struct.pack('!II', index, begin) + b'\xff' * size)
            corrupt.close()

            # Disjoint honest peers deliver piece 2 on A (recovering from corrupt
            # single-source attempt) and piece 3 on B concurrently.
            honest_a = stack.enter_context(self.app.peer(hash_a))
            honest_b = stack.enter_context(self.app.peer(hash_b))
            send(honest_a, 5, b'\x20')
            send(honest_a, 1)
            send(honest_b, 5, b'\x10')
            send(honest_b, 1)

            errors = []

            def serve(sock, expected_index, payload):
                try:
                    for _ in range(piece_len // 16384):
                        index, begin, size = next_block_request(sock)
                        self.assertEqual(index, expected_index)
                        send(sock, 7, struct.pack('!II', index, begin) + payload[begin:begin + size])
                except Exception as err:
                    errors.append(str(err))

            ta = threading.Thread(target=serve, args=(honest_a, 2, good_a[2]))
            tb = threading.Thread(target=serve, args=(honest_b, 3, good_b[3]))
            ta.start()
            tb.start()
            ta.join(timeout=20)
            tb.join(timeout=20)
            self.assertEqual(errors, [])
            wait_for(lambda: self.app.torrent(tid_a)['completed_bytes'] == piece_len)
            wait_for(lambda: self.app.torrent(tid_b)['completed_bytes'] == piece_len)

        with (self.app.root / 'pressure-a.bin').open('rb') as data:
            data.seek(2 * piece_len)
            self.assertEqual(data.read(piece_len), good_a[2])
        with (self.app.root / 'pressure-b.bin').open('rb') as data:
            data.seek(3 * piece_len)
            self.assertEqual(data.read(piece_len), good_b[3])

    def test_stopping_a_rate_limited_upload_releases_the_peer(self):
        torrent, info_hash, _ = make_torrent()
        (self.app.root / 'fixture.bin').write_bytes(PAYLOAD)
        tid = self.app.add(torrent)
        self.app.post('/rate-limits', b'download_kbps=0&upload_kbps=1')
        with self.app.peer(info_hash) as sock:
            send(sock, 2)
            while message(sock) != b'\x01':
                pass
            send(sock, 6, struct.pack('!III', 0, 0, 16384))
            time.sleep(.1)
            started = time.monotonic()
            self.app.post(f'/torrent/stop?id={tid}')
            wait_for(lambda: self.app.torrent(tid)['active_peers'] == 0, seconds=5)
            self.assertLess(time.monotonic() - started, 5)
        self.app.stop()
        self.app.start()
        restored = wait_for(lambda: next((t for t in self.app.get('/status')['torrents'] if t['files']), None))
        self.assertTrue(restored['paused'])

    def test_magnet_metadata_uses_independent_incoming_and_outgoing_ids(self):
        _, _, basic_info = make_torrent()
        # A canonical extra key creates two metadata chunks, so replies must not
        # accidentally replace the extension ID used by subsequent requests.
        metadata = b'd7:comment' + bencode(b'x' * 20000) + basic_info[1:]
        info_hash = hashlib.sha1(metadata).digest()
        errors = []

        class ProxyPeer(socketserver.BaseRequestHandler):
            def handle(self):
                sock = self.request
                sock.settimeout(8)
                try:
                    version, count = read_exact(sock, 2)
                    assert version == 5
                    read_exact(sock, count)
                    sock.sendall(b'\x05\x00')
                    header = read_exact(sock, 4)
                    assert header[:3] == b'\x05\x01\x00'
                    if header[3] == 1:
                        read_exact(sock, 4)
                    elif header[3] == 3:
                        read_exact(sock, read_exact(sock, 1)[0])
                    else:
                        read_exact(sock, 16)
                    read_exact(sock, 2)
                    sock.sendall(b'\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x01')
                    handshake = read_exact(sock, 68)
                    assert handshake[28:48] == info_hash
                    sock.sendall(handshake[:48] + b'-PYMETA-' + os.urandom(12))
                    send(sock, 20, b'\0' + bencode({b'm': {b'ut_metadata': 7}, b'metadata_size': len(metadata)}))
                    served = set()
                    while len(served) < 2:
                        msg = message(sock)
                        if msg[:1] != b'\x14' or msg[1] == 0:
                            continue
                        assert msg[1] == 7, 'client replaced our extension ID with its own'
                        index = int(re.search(br'5:piecei([0-9]+)e', msg).group(1))
                        body = bencode({b'msg_type': 1, b'piece': index, b'total_size': len(metadata)})
                        send(sock, 20, b'\x01' + body + metadata[index*16384:(index+1)*16384])
                        served.add(index)
                except Exception as error:
                    errors.append(str(error))

        with socketserver.ThreadingTCPServer(('127.0.0.1', 0), ProxyPeer) as proxy:
            proxy.daemon_threads = True
            threading.Thread(target=proxy.serve_forever, daemon=True).start()
            try:
                self.app.stop()
                self.app.start(['--proxy', f'socks5://127.0.0.1:{proxy.server_address[1]}'])
                magnet = f'magnet:?xt=urn:btih:{info_hash.hex()}&x.pe=1.1.1.1:6881'
                result = self.app.post('/add-magnet', urlencode({'magnet': magnet, 'paused': 1}).encode())
                item = wait_for(lambda: self.app.torrent(result['torrent_id']) if self.app.torrent(result['torrent_id'])['files'] else None, seconds=20)
                self.assertEqual(item['info_hash'], info_hash.hex())
                self.assertTrue(item['paused'])
                self.assertEqual(errors, [])
            finally:
                proxy.shutdown()

    def test_preallocate_fresh_skips_recheck_and_restart_preserves_mtime(self):
        piece_len = 16384
        piece0 = b'\x00' * piece_len
        piece1 = b'\x2a' * piece_len
        info = {
            b'name': b'prealloc-zero.bin',
            b'length': 2 * piece_len,
            b'piece length': piece_len,
            b'pieces': hashlib.sha1(piece0).digest() + hashlib.sha1(piece1).digest(),
            b'private': 1,
        }
        torrent = bencode({b'info': info})
        info_hash = hashlib.sha1(bencode(info)).digest()
        tid = self.app.add(torrent, prealloc=1)
        item = self.app.torrent(tid)
        self.assertEqual(item['info_hash'], info_hash.hex())
        # Brand-new preallocated files must not trigger a full readback that
        # falsely marks all-zero pieces complete before any peer transfer.
        self.assertEqual(item['completed_bytes'], 0)
        payload_path = self.app.root / 'prealloc-zero.bin'
        self.assertEqual(payload_path.stat().st_size, 2 * piece_len)

        with self.app.peer(info_hash) as sock:
            send(sock, 5, b'\x40')
            send(sock, 1)
            index, begin, size = next_block_request(sock)
            self.assertEqual((index, begin, size), (1, 0, piece_len))
            send(sock, 7, struct.pack('!II', index, begin) + piece1)
            wait_for(lambda: self.app.torrent(tid)['completed_bytes'] == piece_len)

        self.app.stop()
        mtime_before = payload_path.stat().st_mtime_ns
        time.sleep(0.05)
        self.app.start(['--preallocate'])
        restored = wait_for(lambda: next(
            (t for t in self.app.get('/status')['torrents']
             if t['info_hash'] == info_hash.hex() and t['files']),
            None,
        ))
        self.assertEqual(payload_path.stat().st_mtime_ns, mtime_before)
        self.assertEqual(restored['completed_bytes'], piece_len)

        # Removing the resume file must still verify existing disk data.
        self.app.stop()
        for resume_file in (self.app.root / '.rustorrent').glob('*.resume*'):
            resume_file.unlink()
        self.app.start(['--preallocate'])
        rechecked = wait_for(lambda: next(
            (t for t in self.app.get('/status')['torrents']
             if t['info_hash'] == info_hash.hex() and t['files']),
            None,
        ))
        self.assertEqual(rechecked['completed_bytes'], 2 * piece_len)

    def test_interrupted_startup_preserves_hash_selected_files_and_pause_state(self):
        piece_len = 256 * 1024
        file0 = bytes([0x5a]) * (8 * piece_len)
        file1 = bytes([0x3c]) * 16384
        joined = file0 + file1
        pieces = b''.join(
            hashlib.sha1(joined[i:i + piece_len]).digest()
            for i in range(0, len(joined), piece_len)
        )
        info = {
            b'name': b'resume-check-bundle',
            b'piece length': piece_len,
            b'pieces': pieces,
            b'files': [
                {b'length': len(file0), b'path': [b'keep.bin']},
                {b'length': len(file1), b'path': [b'skip.bin']},
            ],
            b'private': 1,
        }
        torrent = bencode({b'info': info})
        info_hash = hashlib.sha1(bencode(info)).digest()
        bundle = self.app.root / 'resume-check-bundle'
        bundle.mkdir()
        (bundle / 'keep.bin').write_bytes(file0)

        result = self.app.post('/add-torrent?paused=1&skip=1&prealloc=1', torrent, 'application/x-bittorrent')
        tid = result['torrent_id']
        # Hash and totals must be visible immediately once loaded.
        wait_for(lambda: self.app.torrent(tid)['info_hash'] == info_hash.hex())
        # Stop immediately (potentially mid-allocation/check) and restart.
        self.app.stop()
        self.app.start()
        torrents = wait_for(lambda: self.app.get('/status')['torrents'] or None)
        self.assertEqual(len(torrents), 1)
        restored = wait_for(lambda: next(
            (t for t in self.app.get('/status')['torrents']
             if t['info_hash'] == info_hash.hex() and t['files']),
            None,
        ))
        self.assertEqual(restored['info_hash'], info_hash.hex())
        self.assertTrue(restored['paused'])
        self.assertEqual(restored['files'][0]['priority'], 2)
        self.assertEqual(restored['files'][1]['priority'], 0)
        self.assertEqual(restored['completed_bytes'], len(file0))


def holepunch_msg(kind, addr, code=0):
    host, port = addr
    return bytes([kind, 0]) + socket.inet_aton(host) + struct.pack('!HI', port, code)


class HolepunchTests(unittest.TestCase):
    """BEP 55 over real sockets: Rustorrent as the relay and as the target."""

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='rustorrent-e2e-')
        self.app = App(self.temp.name)
        self.app.start(utp=True)
        torrent, self.info_hash, _ = make_torrent(private=False)
        self.app.add(torrent)

    def tearDown(self):
        try:
            self.app.stop()
        finally:
            self.app.log.close()
            if os.environ.get('RUSTORRENT_E2E_LOG'):
                print((self.app.root / 'process.log').read_text(errors='replace')[-16000:])
            self.temp.cleanup()

    def punch_peer(self, ext_id):
        """Connects, advertises ut_holepunch and returns the peer's own
        ut_holepunch ID from Rustorrent's extended handshake."""
        sock = self.app.peer(self.info_hash)
        send(sock, 20, b'\0' + bencode({b'm': {b'ut_holepunch': ext_id}}))
        while True:
            msg = message(sock)
            if msg[:2] == b'\x14\x00':
                found = re.search(br'12:ut_holepunchi([0-9]+)e', msg)
                self.assertIsNotNone(found, 'ut_holepunch not advertised')
                return sock, int(found.group(1))

    def next_holepunch(self, sock, ext_id):
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            msg = message(sock)
            if msg[:2] == bytes([20, ext_id]):
                return msg[2:]
        self.fail('no ut_holepunch message')

    def test_relay_introduces_two_connected_peers(self):
        first, their_id = self.punch_peer(5)
        second, _ = self.punch_peer(6)
        with first, second:
            first_addr = first.getsockname()
            second_addr = second.getsockname()
            # Both connections register with the relay asynchronously: until
            # the second one has, the answer is "not connected" (error 2), and
            # until its extension handshake is read, "no support" (error 3).
            pending = {holepunch_msg(2, second_addr, code) for code in (2, 3)}
            deadline = time.monotonic() + 10
            while True:
                send(first, 20, bytes([their_id]) + holepunch_msg(0, second_addr))
                reply = self.next_holepunch(first, 5)
                if reply not in pending or time.monotonic() > deadline:
                    break
                time.sleep(.1)
            self.assertEqual(reply, holepunch_msg(1, second_addr))
            self.assertEqual(self.next_holepunch(second, 6), holepunch_msg(1, first_addr))
            send(first, 20, bytes([their_id]) + holepunch_msg(0, ('127.0.0.1', 9)))
            self.assertEqual(self.next_holepunch(first, 5), holepunch_msg(2, ('127.0.0.1', 9), 2))

    def test_connect_message_opens_a_connection_to_the_target(self):
        target = socket.socket()
        target.bind(('127.0.0.1', 0))
        target.listen(1)
        target.settimeout(10)
        relay, their_id = self.punch_peer(5)
        with relay, target:
            send(relay, 20, bytes([their_id]) + holepunch_msg(1, target.getsockname()))
            conn, _ = target.accept()
            with conn:
                conn.settimeout(5)
                handshake = read_exact(conn, 68)
                self.assertEqual(handshake[28:48], self.info_hash)


if __name__ == '__main__':
    unittest.main(verbosity=2)
