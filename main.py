<<<<<<< HEAD
import os
import sys
import argparse
import logging
import datetime
import importlib.util
import xml.etree.ElementTree as ET
from ssh_connector import SSHConnector

# 1. 설정 및 로거 초기화 (수정: 로거 2개 반환)
def setup_loggers():
    if not os.path.exists('result'):
        os.makedirs('result')
    
    timestamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    log_filename = f"result/result_{timestamp}.log"
    
    # 공통 포맷
    formatter = logging.Formatter('%(asctime)s [%(levelname)s] %(message)s', datefmt='%Y-%m-%d %H:%M:%S')

    # [Logger 1] 결과 기록용 (파일 + 콘솔)
    result_logger = logging.getLogger("VulnResult")
    result_logger.setLevel(logging.INFO)
    
    file_handler = logging.FileHandler(log_filename, encoding='utf-8')
    file_handler.setFormatter(formatter)
    
    stream_handler_res = logging.StreamHandler()
    stream_handler_res.setFormatter(formatter)
    
    result_logger.addHandler(file_handler)
    result_logger.addHandler(stream_handler_res)
    
    # [Logger 2] 실행 과정 표시용 (콘솔 Only)
    # 파일에는 남기지 않고 화면에만 진행상황 출력
    process_logger = logging.getLogger("VulnProcess")
    process_logger.setLevel(logging.INFO)
    
    stream_handler_proc = logging.StreamHandler()
    stream_handler_proc.setFormatter(formatter)
    
    process_logger.addHandler(stream_handler_proc)
    
    # 상위 로거 전파 방지 (중복 출력 방지)
    result_logger.propagate = False
    process_logger.propagate = False
    
    return process_logger, result_logger

# 2. XML 파싱 함수 (수정: category, code 추출 추가)
def parse_xml(xml_file):
    targets = []
    gateway = None
    try:
        tree = ET.parse(xml_file)
        root = tree.getroot()
        
        # Gateway 정보 파싱
        gw_node = root.find('Gateway')
        if gw_node is not None:
            gateway = {child.tag: child.text for child in gw_node}
            gateway['key'] = gw_node.findtext('key') 
            
        # Server 정보 파싱
        for server in root.findall('Server'):
            info = {child.tag: child.text for child in server}
            info['server_id_attr'] = server.get('id')
            
            # [추가됨] db_config 태그가 있으면 하위 요소를 딕셔너리로 파싱하여 저장
            db_node = server.find('db_config')
            if db_node is not None:
                # DB 설정만 담은 별도 딕셔너리 생성
                db_conf = {child.tag: child.text for child in db_node}
                info['db_config'] = db_conf 
            
            targets.append(info)
            
    except Exception as e:
        print(f"[Error] XML 파싱 실패: {e}")
        sys.exit(1)
    return gateway, targets

# 3. 모듈 로더 (수정: 패키지 import 방식 변경)
def load_modules(category, specific_code=None):
    module_list = []
    if not category: return module_list 

    base_path = os.path.join("modules", category)
    
    if not os.path.exists(base_path):
        return module_list

    if os.getcwd() not in sys.path:
        sys.path.append(os.getcwd())

    for root, dirs, files in os.walk(base_path):
        for file in files:
            if file.endswith(".py") and not file.startswith("__"):
                if file == "db_common.py": continue
                if specific_code and specific_code not in file:
                    continue
                
                module_name = file[:-3]
                
                # Construct package name e.g. modules.db
                rel_dir = os.path.relpath(root, ".")
                if rel_dir.startswith("./"):
                    rel_dir = rel_dir[2:]
                pkg_name = rel_dir.replace(os.path.sep, ".")
                
                full_name = f"{pkg_name}.{module_name}"
                
                try:
                    mod = importlib.import_module(full_name)
                    module_list.append(mod)
                except Exception as e:
                    print(f"[Error] 모듈 로드 실패 ({full_name}): {e}")

    return module_list

# 4. 메인 실행 로직
def main():
    parser = argparse.ArgumentParser(description="자동 취약점 진단 도구 (SSH Tunneling)")
    parser.add_argument("--xml", default="serverList.xml")
    # [수정] --category, --code 옵션 제거
    
    args = parser.parse_args()
    
    # [수정] 두 개의 로거를 받아옴
    proc_log, res_log = setup_loggers()
    
    proc_log.info(f"=== 진단 시작: 대상파일[{args.xml}] ===")

    # 1. XML 파싱
    gateway_info, targets = parse_xml(args.xml)
    
    if not gateway_info:
        proc_log.error("XML 파일에 <Gateway> 정보가 없습니다.")
        sys.exit(1)

    # 2. SSH 커넥터 초기화
    ssh_manager = SSHConnector(gateway_info)

    # 3. Target 별 순회
    for target in targets:
        target_name = f"Server_{target.get('server_id_attr')}({target.get('ip')})"
        
        # [수정] XML에서 읽은 category 확인
        category = target.get('category')
        code_filter = target.get('code')
        
        if not category:
            proc_log.error(f"{target_name}: <category> 태그가 정의되지 않아 건너뜁니다.")
            continue

        proc_log.info(f"--- 접속 시도: {target_name} [분야: {category}] ---")
        
        client = None
        tunnel_closer = None
        current_target = target

        if category == 'db':
            # DB Tunneling
            db_port = 3306 
            proc_log.info(f"{target_name} DB 터널링 생성 중 (Target: {target.get('ip')}:{db_port})...")
            
            local_port, closer = ssh_manager.create_tunnel(target.get('ip'), db_port)
            
            if local_port:
                tunnel_closer = closer
                proc_log.info(f"DB 터널 생성 성공 (Local: {local_port} -> Remote: {target.get('ip')}:{db_port})")
                
                # Create a temporary target dict with updated DB config
                current_target = target.copy()
                if 'db_config' not in current_target:
                    current_target['db_config'] = {}
                
                # Update host/port for pymysql and flatten config
                current_target.update(current_target['db_config'])
                if 'db_user' in current_target: current_target['user'] = current_target['db_user']
                if 'db_password' in current_target: current_target['password'] = current_target['db_password']
                current_target['host'] = '127.0.0.1'
                current_target['port'] = local_port
                
            else:
                proc_log.error(f"{target_name} DB 터널 생성 실패.")
                continue

        else:
            # 4. SSH 접속
            client = ssh_manager.get_target_client(target)
            
            if client is None:
                proc_log.error(f"{target_name} 접속 실패. 진단을 건너뜁니다.")
                continue
            proc_log.info(f"{target_name} 접속 성공. 진단을 수행합니다.")

        # [수정] 서버별로 필요한 모듈 로드 (Main Loop 안으로 이동)
        modules = load_modules(category, code_filter)
        if not modules:
            proc_log.warning(f"{target_name}: 실행할 모듈이 없습니다 (Category: {category})")
        
        # 5. 모듈 실행
        for mod in modules:
            try:
                severity, code, item_name, details = mod.check(client, current_target)
                
                # [수정] 진단 결과는 res_log(파일+화면) 사용
                if not details:
                    res_log.info(f"[{severity}] [{code}] {item_name} : 양호")
                else:
                    for issue in details:
                        log_msg = f"[{severity}] [{code}] {item_name} : [취약] {issue}"
                        if severity in ["H", "M"]:
                            res_log.warning(log_msg)
                        else:
                            res_log.info(log_msg)
                            
            except Exception as e:
                # 에러는 프로세스 로그에만 남길지, 결과에 남길지 선택 (여기선 결과 파일에도 남김)
                res_log.error(f"스크립트 오류 ({mod}): {e}")
        
        # 6. 접속 종료
        if client:
            client.close()
        if tunnel_closer:
            tunnel_closer()
        proc_log.info(f"--- {target_name} 진단 완료 및 접속 해제 ---")

    ssh_manager.close()
    proc_log.info("=== 모든 진단 완료 ===")

if __name__ == "__main__":
    main()
=======
import os
import sys
import argparse
import logging
import datetime
import importlib.util
import xml.etree.ElementTree as ET

# 1. 설정 및 로거 초기화
def setup_logger():
    if not os.path.exists('result'):
        os.makedirs('result')
    
    timestamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    log_filename = f"result/result_{timestamp}.log"
    
    logger = logging.getLogger("VulnScanner")
    logger.setLevel(logging.INFO)
    
    # 포맷: [시간] [중요도] [항목코드] 메시지
    formatter = logging.Formatter('%(asctime)s [%(levelname)s] %(message)s', datefmt='%Y-%m-%d %H:%M:%S')
    
    # 파일 핸들러 (result 디렉토리에 저장)
    file_handler = logging.FileHandler(log_filename, encoding='utf-8')
    file_handler.setFormatter(formatter)
    
    # 콘솔 핸들러 (화면 출력)
    stream_handler = logging.StreamHandler()
    stream_handler.setFormatter(formatter)
    
    logger.addHandler(file_handler)
    logger.addHandler(stream_handler)
    
    return logger

# 2. XML 파싱 함수
def parse_xml(xml_file):
    targets = []
    try:
        tree = ET.parse(xml_file)
        root = tree.getroot()
        for server in root.findall('Server'):
            info = {child.tag: child.text for child in server}
            info['server_id_attr'] = server.get('id') # 속성값 가져오기
            targets.append(info)
    except Exception as e:
        print(f"[Error] XML 파싱 실패: {e}")
        sys.exit(1)
    return targets

# 3. 모듈 로더 (동적으로 스크립트 불러오기)
def load_modules(category, specific_code=None):
    module_list = []
    base_path = os.path.join("modules", category)
    
    if not os.path.exists(base_path):
        return module_list

    # 해당 디렉토리의 모든 py 파일 탐색
    for root, dirs, files in os.walk(base_path):
        for file in files:
            if file.endswith(".py") and not file.startswith("__"):
                # 특정 코드 옵션이 있으면 필터링
                if specific_code and specific_code not in file:
                    continue
                
                module_name = file[:-3]
                file_path = os.path.join(root, file)
                
                # 모듈 동적 로딩 spec 생성
                spec = importlib.util.spec_from_file_location(module_name, file_path)
                mod = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(mod)
                
                module_list.append(mod)
    
    return module_list

# 4. 메인 실행 로직
def main():
    parser = argparse.ArgumentParser(description="자동 취약점 진단 도구")
    parser.add_argument("--xml", default="serverList.xml", help="진단 대상 XML 파일 경로")
    parser.add_argument("--category", required=True, help="진단 분야 (예: os, web, db)")
    parser.add_argument("--code", help="특정 진단 항목 코드 (예: os_001). 지정 시 해당 파일만 실행")
    
    args = parser.parse_args()
    
    logger = setup_logger()
    logger.info(f"=== 진단 시작: 분야[{args.category}] 대상파일[{args.xml}] ===")

    # 진단 대상 로드
    targets = parse_xml(args.xml)
    
    # 진단 스크립트 로드
    modules = load_modules(args.category, args.code)
    
    if not modules:
        logger.error(f"실행할 진단 스크립트를 찾을 수 없습니다: modules/{args.category}")
        sys.exit(1)

    # 순차적 진단 수행
    for target in targets:
        target_name = f"Server_{target.get('server_id_attr')}"
        logger.info(f"--- 진단 대상: {target_name} 시작 ---")
        
        for mod in modules:
            try:
                # details는 이제 리스트(List) 형태입니다.
                severity, code, item_name, details = mod.check(target)
                
                # [판단 로직] 리스트가 비어있는지 확인
                if not details:
                    # 리스트가 비어있음 -> 취약점 없음 -> 양호
                    # 양호할 때는 중요도가 높더라도 정보성(INFO) 로그로 기록하거나,
                    # 필요하다면 양호 전용 태그를 달 수 있습니다.
                    logger.info(f"[{severity}] [{code}] {item_name} : 양호")
                
                else:
                    # 리스트에 내용이 있음 -> 취약
                    # 발견된 모든 취약점(detail)을 순회하며 기록
                    for issue in details:
                        log_msg = f"[{severity}] [{code}] {item_name} : [취약] {issue}"
                        
                        # 중요도(H)인 항목에서 취약점이 발견되었으므로 Warning/Critical 레벨 사용
                        if severity == "H":
                            logger.warning(log_msg)
                        elif severity == "M":
                            logger.warning(log_msg)
                        else:
                            logger.info(log_msg)
                    
            except Exception as e:
                logger.error(f"스크립트 실행 중 오류 발생 ({mod}): {e}")
                
    logger.info("=== 모든 진단이 완료되었습니다. 결과는 result 폴더를 확인하세요. ===")

if __name__ == "__main__":
    main()
>>>>>>> main
