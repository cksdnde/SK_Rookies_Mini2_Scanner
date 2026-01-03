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
