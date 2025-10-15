import csv
import requests
import time

VT_API_KEY = "8225445c9d8578e5d54ff4402974e7da92f72802ad76873eb0a219b220ed9101"  
VT_API_URL = "https://www.virustotal.com/api/v3/ip_addresses/{ip}"

DELAY_SECONDS = 16

CSV_FILE_NAME = 'threat_list.csv'  
REPORT_FILE_NAME = 'malicious_report.csv' 

unique_ips = set()
malicious_ips_report = []

try:
    with open(CSV_FILE_NAME, mode='r', newline='', encoding='utf-8') as csvfile:
        reader = csv.reader(csvfile)

       
        try:
            header = next(reader)
            print(f"Basliq oxundu: {header}")
        except StopIteration:
          
            print(f"XEBERDARLIQ: '{CSV_FILE_NAME}' fayli bosdur.")
            exit() 

        for row in reader:
            if row:
                ip_address = row[0]
                unique_ips.add(ip_address)

except FileNotFoundError:
    print(f"XETA: '{CSV_FILE_NAME}' fayli tapilmadi. Zehmet olmasa, fayli kodun yaninda yerlesdirin.")
    exit()
except Exception as e:
    print(f"Gozlenilmeyen xeta bas verdi (CSV oxunmasi): {e}")
    exit()

if unique_ips:
    print("\n--- Analiz ucun temizlenmis IP Siyahisi ---")
    print(f"Cemi unikal IP sayi: {len(unique_ips)}")

    ip_list_to_check = list(unique_ips)
    print("Yoxlanilacaq ilk 5 IP:", ip_list_to_check[:5])

    print(f"\n--- {len(unique_ips)} IP Ünvaninin VirusTotal-da yoxlanilmasi Başlayir ---")

    for ip_address in unique_ips:

        url = VT_API_URL.format(ip=ip_address)
        headers = {
            "x-apikey": VT_API_KEY,
            "accept": "application/json"
        }

        try:
            response = requests.get(url, headers=headers)

            if response.status_code == 200:
                data = response.json()

                stats = data.get('data', {}).get('attributes', {}).get('last_analysis_stats', {})
                malicious_count = stats.get('malicious', 0)

                if malicious_count > 0:
                    malicious_ips_report.append({
                        'IP': ip_address,
                        'Malicious_Detections': malicious_count,
                        'VT_Link': f"https://www.virustotal.com/gui/ip-address/{ip_address}/details"
                    })
                    print(f"[!] {ip_address}: {malicious_count} zererli askarlama tapildi!")
                else:
                    print(f"[+] {ip_address}: Temiz gorundu.")

            elif response.status_code == 429:
                
                print(f"XETA: {ip_address} ucun limit asildi (429). 1 deqiqe gozleyirem...")
                time.sleep(60)
                continue

            else:
                print(f"XETA: {ip_address} ucun API sorgusu ugursuz oldu. Status: {response.status_code}")

        except requests.exceptions.RequestException as e:
            print(f"Sebeke Xetasi ({ip_address}): {e}")

               time.sleep(DELAY_SECONDS)

    if malicious_ips_report:
        print("\n--- Yekun Zererli Hesabatin CSV-ye Yazilmasi ---")

        try:
            with open(REPORT_FILE_NAME, mode='w', newline='', encoding='utf-8') as report_file:
                fieldnames = ['IP', 'Malicious_Detections', 'VT_Link']
                writer = csv.DictWriter(report_file, fieldnames=fieldnames)

                writer.writeheader()  

                for item in malicious_ips_report:
                    writer.writerow(item)

                print(
                    f"\n[UGUR] Hesabat '{REPORT_FILE_NAME}' faylina yazildi. Cemi {len(malicious_ips_report)} zererli IP tapildi.")

        except Exception as e:
            print(f"[CIDDI XETA] Hesabat fayli yazila bilmedi: {e}")

    else:
        print("\nBütün yoxlanilmis IP unvanlari temiz gorundu. Hesabat fayli yaradilmadi.")

else:
    print("\nCSV faylı bosdur ve ya IP unvanlari çixarilmadi. Proqram bitdi.")
