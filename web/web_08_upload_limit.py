import subprocess
import web.web_08_nginx_config

def check_process(process_name):
    try:
        result = subprocess.run(['ps', 'aux'], capture_output=True, text=True)
        filtered_processes = subprocess.run(['grep', process_name], input=result.stdout, text=True, capture_output=True)
        return bool(filtered_processes.stdout.strip())
    except Exception as e:
        print(f"Error checking processes: {e}")
        return False

def main():
    print("")
    print("======================= WEB-08 파일 업로드 및 다운로드 용량 제한 =========================")
    nginx_running = check_process('nginx')
    
    if nginx_running:
        print(f"       Nginx is running: {nginx_running}")
        web.web_08_nginx_config.main()
    else:
        print("       Nginx is not running")
