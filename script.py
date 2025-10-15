import csv
import requests
import time

# --- 1. KONFİQURASİYA PARAMETRLƏRİ ---
# API Açarı və URL
VT_API_KEY = "8225445c9d8578e5d54ff4402974e7da92f72802ad76873eb0a219b220ed9101"  # Zəhmət olmasa, öz açarınızla əvəz edin!
VT_API_URL = "https://www.virustotal.com/api/v3/ip_addresses/{ip}"

# API Limitini nəzərə alırıq: Pulsuz açarlar adətən dəqiqədə 4 sorğuya icazə verir (Delay 16 saniyə)
DELAY_SECONDS = 16

# Fayl adları
CSV_FILE_NAME = 'threat_list.csv'  # Splunk-dan çıxarılmış IP siyahısı
REPORT_FILE_NAME = 'malicious_report.csv'  # Yekun zərərli IP-lərin yazılacağı fayl

# Daxili dəyişənlər
unique_ips = set()
malicious_ips_report = []

# --- 2. CSV FAYLININ OXUNMASI VƏ TƏMİZLƏNMƏSİ ---

try:
    with open(CSV_FILE_NAME, mode='r', newline='', encoding='utf-8') as csvfile:
        reader = csv.reader(csvfile)

        # Başlıq sətrini oxuyub ötürürük
        try:
            header = next(reader)
            print(f"Başlıq oxundu: {header}")
        except StopIteration:
            # Fayl boşdursa
            print(f"XƏBƏRDARLIQ: '{CSV_FILE_NAME}' faylı boşdur.")
            exit()  # Kodu burada bitiririk

        # Hər bir məlumat sətri üzərində dövr edirik
        for row in reader:
            if row:
                ip_address = row[0]
                unique_ips.add(ip_address)

except FileNotFoundError:
    print(f"XƏTA: '{CSV_FILE_NAME}' faylı tapılmadı. Zəhmət olmasa, faylı kodun yanında yerləşdirin.")
    exit()
except Exception as e:
    print(f"Gözlənilməyən xəta baş verdi (CSV oxunması): {e}")
    exit()

# --- 3. UNİKAL İP SİYAHISININ VİRUSTOTAL-DA YOQLANMASI ---

if unique_ips:
    print("\n--- Analiz üçün Təmizlənmiş IP Siyahısı ---")
    print(f"Cəmi unikal IP sayı: {len(unique_ips)}")

    # Nümunə çapı
    ip_list_to_check = list(unique_ips)
    print("Yoxlanılacaq ilk 5 IP:", ip_list_to_check[:5])

    print(f"\n--- {len(unique_ips)} IP Ünvanının VirusTotal-da Yoxlanılması Başlayır ---")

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

                # Zərərli aşkarlama sayını çıxarırıq
                stats = data.get('data', {}).get('attributes', {}).get('last_analysis_stats', {})
                malicious_count = stats.get('malicious', 0)

                if malicious_count > 0:
                    malicious_ips_report.append({
                        'IP': ip_address,
                        'Malicious_Detections': malicious_count,
                        'VT_Link': f"https://www.virustotal.com/gui/ip-address/{ip_address}/details"
                    })
                    print(f"[!] {ip_address}: {malicious_count} zərərli aşkarlama tapıldı!")
                else:
                    print(f"[+] {ip_address}: Təmiz göründü.")

            elif response.status_code == 429:
                # Limit aşılarsa, dərhal gözləyirik
                print(f"XƏTA: {ip_address} üçün limit aşıldı (429). 1 dəqiqə gözləyirəm...")
                time.sleep(60)
                continue

            else:
                print(f"XƏTA: {ip_address} üçün API sorğusu uğursuz oldu. Status: {response.status_code}")

        except requests.exceptions.RequestException as e:
            print(f"Şəbəkə Xətası ({ip_address}): {e}")

        # Gözləmə müddəti
        time.sleep(DELAY_SECONDS)

    # --- 4. YEKUN HESABATIN CSV FAYLINA YAZILMASI ---

    if malicious_ips_report:
        print("\n--- Yekun Zərərli Hesabatın CSV-yə Yazılması ---")

        try:
            with open(REPORT_FILE_NAME, mode='w', newline='', encoding='utf-8') as report_file:
                fieldnames = ['IP', 'Malicious_Detections', 'VT_Link']
                writer = csv.DictWriter(report_file, fieldnames=fieldnames)

                writer.writeheader()  # Başlıq sətrini yazır

                for item in malicious_ips_report:
                    writer.writerow(item)

                print(
                    f"\n[UĞUR] Hesabat '{REPORT_FILE_NAME}' faylına yazıldı. Cəmi {len(malicious_ips_report)} zərərli IP tapıldı.")

        except Exception as e:
            print(f"[CİDDİ XƏTA] Hesabat faylı yazıla bilmədi: {e}")

    else:
        print("\nBütün yoxlanılmış IP ünvanları təmiz göründü. Hesabat faylı yaradılmadı.")

else:
    print("\nCSV faylı boşdur və ya IP ünvanları çıxarılmadı. Proqram bitdi.")