import paramiko
import os
import socket
import threading
import select

class SSHConnector:
    def __init__(self, gateway_info):
        self.gateway_info = gateway_info
        self.jump_client = None

    def _get_auth_params(self, info):
        """
        정보 딕셔너리에서 인증 방식(Key 또는 Password)을 추출하여
        paramiko connect 함수에 전달할 인자 딕셔너리를 구성
        """
        params = {
            'hostname': info['ip'],
            'port': int(info.get('port', 22)),
            'username': info['user'],
        }
        
        # 1순위: PEM 키 파일 확인
        if 'key' in info and info['key']:
            key_path = info['key']
            if os.path.exists(key_path):
                params['key_filename'] = key_path
            else:
                print(f"[Warning] 키 파일을 찾을 수 없음: {key_path}")
        
        # 2순위: 비밀번호 확인 (키가 없거나 실패 시 대비, 혹은 키에 passphrase가 없는 경우)
        if 'pwd' in info and info['pwd']:
            params['password'] = info['pwd']
            
        return params

    def connect_gateway(self):
        """1단계: Gateway 접속 (Key 기반)"""
        try:
            self.jump_client = paramiko.SSHClient()
            self.jump_client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
            
            print(f"[SSH] Gateway({self.gateway_info['ip']}) 접속 시도 (Key)...")
            
            # 인증 정보 추출 및 접속
            auth_params = self._get_auth_params(self.gateway_info)
            self.jump_client.connect(**auth_params)
            
            return True
        except Exception as e:
            print(f"[Error] Gateway 접속 실패: {e}")
            return False

    def get_target_client(self, target_info):
        """2단계: 내부 서버 접속 (Key 기반 + Tunneling)"""
        if not self.jump_client:
            if not self.connect_gateway():
                return None

        try:
            transport = self.jump_client.get_transport()
            
            target_ip = target_info['ip']
            target_port = int(target_info.get('port', 22))
            
            dest_addr = (target_ip, target_port)
            local_addr = ('0.0.0.0', 0)
            
            # 터널 생성
            channel = transport.open_channel("direct-tcpip", dest_addr, local_addr)

            target_client = paramiko.SSHClient()
            target_client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
            
            # 인증 정보 추출
            auth_params = self._get_auth_params(target_info)
            
            # [중요] 터널링된 채널을 sock 인자로 전달
            auth_params['sock'] = channel
            
            # 여기서 connect 호출 시 key_filename이 포함된 auth_params가 들어감
            target_client.connect(**auth_params)
            
            return target_client
            
        except Exception as e:
            print(f"[Error] Target({target_info['ip']}) 접속 실패: {e}")
            return None

    def create_tunnel(self, remote_host, remote_port):
        """
        Opens a local port forwarding tunnel to remote_host:remote_port via the gateway.
        Returns: (local_port, close_callback)
        """
        if not self.jump_client:
            if not self.connect_gateway():
                return None, None

        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.bind(('127.0.0.1', 0))
            sock.listen(5)
            local_port = sock.getsockname()[1]
        except Exception as e:
            print(f"[Error] Failed to bind local port: {e}")
            return None, None

        stop_event = threading.Event()

        def tunnel_handler(client_sock):
            chan = None
            try:
                transport = self.jump_client.get_transport()
                chan = transport.open_channel('direct-tcpip', (remote_host, remote_port), client_sock.getpeername())
                if chan is None:
                    client_sock.close()
                    return

                while True:
                    r, _, _ = select.select([client_sock, chan], [], [])
                    if client_sock in r:
                        data = client_sock.recv(1024)
                        if len(data) == 0: break
                        chan.send(data)
                    if chan in r:
                        data = chan.recv(1024)
                        if len(data) == 0: break
                        client_sock.send(data)
            except Exception:
                pass
            finally:
                if chan: chan.close()
                client_sock.close()

        def accept_loop():
            while not stop_event.is_set():
                r, _, _ = select.select([sock], [], [], 1.0)
                if sock in r:
                    try:
                        client, _ = sock.accept()
                        t = threading.Thread(target=tunnel_handler, args=(client,), daemon=True)
                        t.start()
                    except OSError:
                        break # Socket closed
            try:
                sock.close()
            except:
                pass

        t = threading.Thread(target=accept_loop, daemon=True)
        t.start()

        def closer():
            stop_event.set()
            # Force close socket to unblock accept if select delay is issue
            try:
                sock.close()
            except:
                pass
        
        return local_port, closer

    def close(self):
        if self.jump_client:
            self.jump_client.close()
