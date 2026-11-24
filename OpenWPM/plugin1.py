import os
from pathlib import Path
import sqlite3
import json
from urllib.parse import urlparse
import threading
import time
import asyncio
from datetime import datetime, timedelta
from contextlib import asynccontextmanager

from fastapi import FastAPI, Query
from openwpm.task_manager import TaskManager
from openwpm.config import BrowserParams, ManagerParams
from openwpm.command_sequence import CommandSequence
from openwpm.storage.sql_provider import SQLiteStorageProvider

os.environ["OBJC_DISABLE_INITIALIZE_FORK_SAFETY"] = "YES"
db_path = os.path.abspath("./db.sqlite")
storage_provider = SQLiteStorageProvider(db_path)
data_directory_path = Path(os.path.abspath("./"))


CLEANUP_INTERVAL_SECONDS = 600

def delete_expired_records():

    if not os.path.exists(db_path):
        print("[🧹] Backend Daemon: Archivo de base de datos no encontrado. Saltando limpieza...")
        return
        
    print("[🧹] Backend Daemon: Buscando telemetría obsoleta para purgar...")
    
    segundos_ttl = 60
    deadline_timestamp = time.time() - segundos_ttl

    tables = (
            "http_requests", "http_responses", "http_redirects", "javascript",
            "javascript_cookies", "navigations", "callstacks", "dns_responses",
            "incomplete_visits", "crawl_history", "site_visits",
        )
    
    conn = sqlite3.connect(db_path)
    cursor = conn.cursor()
    
    try:
        cursor.execute("SELECT name FROM sqlite_master WHERE type='table'")
        existing_tables = {row[0] for row in cursor.fetchall()}

        if "crawl_history" in existing_tables:
            
            cursor.execute("""
                SELECT DISTINCT visit_id 
                FROM crawl_history 
                WHERE CAST(json_extract(arguments, '$.start_time') AS REAL) < ?
                  AND json_valid(arguments) 
                  AND visit_id IS NOT NULL
            """, (deadline_timestamp,))
            
            expired_visits = [row[0] for row in cursor.fetchall()]
            
            if expired_visits:
                placeholders = ",".join("?" for _ in expired_visits)
                
                for table in tables:
                    if table in existing_tables:
                        cursor.execute(f"PRAGMA table_info({table})")
                        columns = {row[1] for row in cursor.fetchall()}
                        
                        if "visit_id" in columns:
                            cursor.execute(
                                f"DELETE FROM {table} WHERE visit_id IN ({placeholders})", 
                                expired_visits
                            )
                conn.commit()

                print(f"[🗑️] Purga exitosa. Eliminados registros de {len(expired_visits)} visitas obsoletas de la DB.")
            else:
                print("[🧹] No se encontraron visitas obsoletas que superen el tiempo límite.")
        else:
            print("[!] Alerta: 'crawl_history' no encontrada. Ejecutando limpieza estructural genérica...")
            cursor.execute("DELETE FROM http_requests WHERE visit_id NOT IN (SELECT DISTINCT visit_id FROM http_responses)")
            conn.commit()
            
    except Exception as e:
        conn.rollback()
        print(f"[!] Error crítico durante la limpieza de la DB: {e}")
    finally:
        conn.close()

async def periodic_cleanup_loop():
    print("Cleaning loop started correctly.")
    while True:
        try:
            await asyncio.sleep(CLEANUP_INTERVAL_SECONDS)
            delete_expired_records()
        except asyncio.CancelledError:
            print("Cleaning task aborted")
            break
        except Exception as e:
            print(f"Unexpected error in cleanup loop: {e}")

@asynccontextmanager
async def lifespan(app: FastAPI):
    cleanup_task = asyncio.create_task(periodic_cleanup_loop())
    yield
    cleanup_task.cancel()
    await asyncio.gather(cleanup_task, return_exceptions=True)

app = FastAPI(lifespan=lifespan)

TRACKERS_JSON = []
json_local_path = os.path.abspath("./services.json")

with open(json_local_path, "r", encoding="utf-8") as f:
    data = json.load(f)
                
extracted_keywords = set()
services = data.get("categories", {})

for category_name, domain_list in services.items():
    if isinstance(domain_list, list):
        for domain in domain_list:
            if isinstance(domain, str):
                kw = domain.split('.')[0].lower()
                if len(kw) > 3: 
                    extracted_keywords.add(kw)

TRACKERS_JSON = list(extracted_keywords)
            
NUM_BROWSERS = 3
request_counter = 0

manager_params = ManagerParams(data_directory=data_directory_path)
manager_params.log_path = Path(os.path.abspath("./openwpm.log"))

manager_params.num_browsers = NUM_BROWSERS
browser_params_list = []

for _ in range(NUM_BROWSERS):
    browser_params = BrowserParams(display_mode="headless")
    browser_params.firefox_preferences = {
        "network.cookie.cookieBehavior": 0,
        "privacy.trackingprotection.enabled": False
    }
    browser_params.http_instrument = True
    browser_params.js_instrument = True
    browser_params_list.append(browser_params)

print("Launching Global OpenWPM TaskManager...")

manager = TaskManager(
    manager_params_temp=manager_params,
    browser_params_temp=browser_params_list,
    structured_storage_provider=storage_provider,
    unstructured_storage_provider=None
) 

@app.get("/analyze")
def basic_test(url: str):
    global request_counter
    try:
        if not url.startswith("http://") and not url.startswith("https://"):
            url = "https://" + url

        assigned_index = request_counter % NUM_BROWSERS
        request_counter += 1

        print(f"Crawling {url} with browser: {assigned_index}")
        
        command_sequence = CommandSequence(url)
        command_sequence.blocking = True

        command_sequence.get(url)
        manager.execute_command_sequence(command_sequence, assigned_index)

        print(f"Crawl successful for {url} in browser {assigned_index}!")

        return {
            "status": "success",
            "message": "Crawl finished. Data has been saved to the database.",
            "target_url": url
        }
    
    except Exception as e:
        print(f"Error during crawl for {url}: {e}")
        return {
            "status": "error",
            "message": str(e),
            "target_url": url
        }
    
@app.on_event("shutdown")
def shutdown_event():
    print("Closing Global OpenWPM TaskManager...")
    manager.close()

@app.get("/results")
def get_database_results(url: str = Query(..., description="OpenWPM scan of the visited web page")):
    db_path = os.path.abspath("./db.sqlite")
    if not os.path.exists(db_path):
        return {"status": "error", "message": "Database file not found yet. Run an analysis first."}

    conn = sqlite3.connect(db_path)
    cursor = conn.cursor()  

    total_requests = 0
    total_cookies = 0
    user_agent = "Unknown"
    http_accept = "Unknown"
    detected_os = "Unknown"
    detected_browser = "Unknown"

    first_party_requests = 0
    third_party_requests = 0
    trackers_detected_list = set()
    cname_trackers_list = set()

    first_party_details = []
    trackers_details = []
    unclassified_third_party_details = []

    screen_size_requested = False
    color_depth_requested = False
    webrtc_ip_leak_requested = False
    font_fingerprinting_detected = False
    language_requested = False
    platform_requested = False

    canvas_fingerprinting_detected = False
    webgl_fingerprinting_detected = False
    audio_fingerprinting_detected = False
    hardware_devices_enumerated = False
    local_storage_accessed = False
    indexeddb_accessed = False
    ip_lookup_services_detected = False
    battery_fingerprinting_detected = False
    geolocation_api_accessed = False

    cookies_summary = {
            "total_cookies": total_cookies,
            "first_party_session": 0,
            "first_party_persistent": 0,
            "third_party_session": 0,
            "third_party_persistent": 0,
            "immortal_session_cookies_detected": 0
        }
        
    cookies_list = []  

    try:
        cursor.execute("""
            SELECT visit_id 
            FROM http_requests 
            WHERE url LIKE ? 
            ORDER BY id ASC 
            LIMIT 1
        """, (f"%{url}%",))
        
        visit_row = cursor.fetchone()
        
        if not visit_row:
            return {
                "status": "expired", 
                "message": "The privacy telemetry for this URL has expired or has been cleared due to age policy."
            }
            
        current_visit_id = visit_row[0]

        cursor.execute("SELECT COUNT(*) FROM http_requests WHERE visit_id = ?", (current_visit_id,))
        total_requests = cursor.fetchone()[0]

        cursor.execute("PRAGMA table_info(javascript_cookies);")
        cookie_columns = [col[1] for col in cursor.fetchall()]

        cursor.execute("SELECT * FROM javascript_cookies WHERE visit_id = ?;", (current_visit_id,))
        cookie_rows = cursor.fetchall()
        total_cookies = len(cookie_rows)

        clean_base_domain = url.replace("https://", "").replace("http://", "").split("/")[0].replace("www.", "")

        for row in cookie_rows:
            cookie_obj = dict(zip(cookie_columns, row))

            raw_host = cookie_obj.get("host", "")
            clean_host = raw_host.lstrip('.')

            if clean_host in clean_base_domain or clean_base_domain.endswith(clean_host) or clean_host.endswith(clean_base_domain):
                party_type = "first_party"
            else:
                party_type = "third_party"

            if cookie_obj.get("is_session") == 1 or not cookie_obj.get("expiry"):
                lifecycle = "session"
            else:
                lifecycle = "persistent"

            is_immortal_evasion = False
            expiry_str = cookie_obj.get("expiry", "")
            if lifecycle == "session" and expiry_str:
                if "9999" in str(expiry_str):
                    is_immortal_evasion = True
                    cookies_summary["immortal_session_cookies_detected"] += 1

            matriz_key = f"{party_type}_{lifecycle}"
            if matriz_key in cookies_summary:
                cookies_summary[matriz_key] += 1

            raw_value = cookie_obj.get("value", "")
            truncated_value = raw_value[:50] + "..." if len(str(raw_value)) > 50 else raw_value

            cookies_list.append({
                "domain": clean_host,
                "domain_raw": raw_host,
                "name": cookie_obj.get("name"),
                "value": truncated_value,
                "party_type": party_type,
                "lifecycle": lifecycle,
                "is_immortal_evasion": is_immortal_evasion,
                "is_http_only": bool(cookie_obj.get("is_http_only", False)),
                "is_secure_encrypted": bool(cookie_obj.get("is_secure", 0)),
                "expiry": expiry_str
            })
        
        cursor.execute("""
            SELECT headers 
            FROM http_requests 
            WHERE visit_id = ? 
            ORDER BY id ASC 
            LIMIT 1
        """, (current_visit_id,))
        first_request_raw = cursor.fetchone()
        
        if first_request_raw and first_request_raw[0]:
            try:
                headers_list = json.loads(first_request_raw[0])
                for header_name, header_value in headers_list:
                    if header_name.lower() == "user-agent":
                        user_agent = header_value
                    elif header_name.lower() == "accept":
                        http_accept = header_value
            except Exception:
                pass

        ua_lower = user_agent.lower()
        if "macintosh" in ua_lower or "mac os" in ua_lower: detected_os = "macOS"
        elif "windows" in ua_lower: detected_os = "Windows"
        elif "linux" in ua_lower: detected_os = "Linux"
            
        if "firefox" in ua_lower: detected_browser = "Firefox"
        elif "chrome" in ua_lower: detected_browser = "Chrome"

        cursor.execute("SELECT url FROM http_requests WHERE visit_id = ?", (current_visit_id,))
        all_urls = [row[0] for row in cursor.fetchall()]

        global TRACKERS_JSON
        
        ip_services_keywords = ["ipify", "ipinfo", "maxmind", "icanhazip", "ip-api", "geoip"]

        for req_url in all_urls:
            url_str = str(req_url).lower()
            
            if any(keyword in url_str for keyword in ip_services_keywords):
                ip_lookup_services_detected = True

            host_extracted = url_str.split('/')[2] if len(url_str.split('/')) > 2 else url_str
            clean_request_host = host_extracted.lstrip('.') 
            
            request_item = {"url": str(req_url), "host": host_extracted}

            if clean_request_host in clean_base_domain or clean_base_domain.endswith(clean_request_host) or clean_request_host.endswith(clean_base_domain):
                first_party_requests += 1
                first_party_details.append(request_item)
            else:
                third_party_requests += 1
                matched_keyword = next((kw for kw in TRACKERS_JSON if kw in url_str), None)

                if matched_keyword:
                    domain_only = url_str.split("//")[-1].split("/")[0]
                    trackers_detected_list.add(domain_only)
                    
                    request_item["reason"] = matched_keyword
                    trackers_details.append(request_item)
                else:
                    unclassified_third_party_details.append(request_item)

        cursor.execute("""
            SELECT hostname, canonical_name 
            FROM dns_responses 
            WHERE visit_id = ? AND canonical_name IS NOT NULL AND canonical_name != ''
        """, (current_visit_id,))
        
        for hostname, cname in cursor.fetchall():
            host_str = hostname.lower()
            cname_str = cname.lower()
            
            if clean_base_domain in host_str and clean_base_domain not in cname_str:
                
                if any(kw in cname_str for kw in TRACKERS_JSON or ["sc-cdn", "edge", "omtrdc", "demdex"]):
                    cname_trackers_list.add(f"{hostname} -> {cname}")
        
        cursor.execute("SELECT symbol FROM javascript WHERE visit_id = ?", (current_visit_id,))
        js_symbols = [row[0] for row in cursor.fetchall()]
        
        for symbol in js_symbols:
            symbol_str = str(symbol).lower()

            if "screen.width" in symbol_str or "screen.height" in symbol_str: screen_size_requested = True
            if "screen.colordepth" in symbol_str or "pixeldepth" in symbol_str: color_depth_requested = True
            if "rtcpeerconnection" in symbol_str or "createoffer" in symbol_str: webrtc_ip_leak_requested = True
            if "offsetwidth" in symbol_str or "offsetheight" in symbol_str or "getboundingclientrect" in symbol_str: font_fingerprinting_detected = True
            if "navigator.language" in symbol_str or "navigator.languages" in symbol_str: language_requested = True
            if "navigator.platform" in symbol_str: platform_requested = True
            if "htmlcanvaselement.todataurl" in symbol_str or "canvasrenderingcontext2d.getimagedata" in symbol_str: canvas_fingerprinting_detected = True
            if "webglrenderingcontext" in symbol_str or "webgl2renderingcontext" in symbol_str: webgl_fingerprinting_detected = True

            if "audiocontext" in symbol_str or "audiodestinationnode" in symbol_str: audio_fingerprinting_detected = True
            if "enumeratedevices" in symbol_str or "mediadevices" in symbol_str: hardware_devices_enumerated = True
            if "localstorage" in symbol_str or "sessionstorage" in symbol_str: local_storage_accessed = True
            if "indexeddb" in symbol_str: indexeddb_accessed = True
            if "getbattery" in symbol_str or "battery" in symbol_str: battery_fingerprinting_detected = True
            if "geolocation" in symbol_str: geolocation_api_accessed = True

    except sqlite3.OperationalError as e:
        return {"status": "error", "message": f"Database error: {str(e)}"}
    finally:
        conn.close()
        
    score_cookies_risk = 0.0
    for ck in cookies_list:
        if ck["lifecycle"] == "session":
            base_value = 0 if ck["party_type"] == "first_party" else 1
        else:
            base_value = 3 if ck["party_type"] == "first_party" else 4
        
        is_blacklisted = any(kw in ck["domain"].lower() for kw in TRACKERS_JSON)
        blacklist_plus = 2.0 if (ck["party_type"] == "third_party" and is_blacklisted) else 1.0
        
        score_cookies_risk += (base_value * blacklist_plus)
        score_cookies_risk = score_cookies_risk

    score_javascript_risk = 0.0
    if canvas_fingerprinting_detected: score_javascript_risk += 15
    if webgl_fingerprinting_detected: score_javascript_risk += 10
    if audio_fingerprinting_detected: score_javascript_risk += 10
    if webrtc_ip_leak_requested: score_javascript_risk += 20
    if local_storage_accessed or indexeddb_accessed: score_javascript_risk += 10
    if geolocation_api_accessed: score_javascript_risk += 5
    if screen_size_requested or color_depth_requested: score_javascript_risk += 5
    if language_requested: score_javascript_risk += 5
    if font_fingerprinting_detected: score_javascript_risk += 5
    
    if platform_requested or detected_os != "Unknown" or detected_browser != "Unknown":
        score_javascript_risk += 10
        
    if hardware_devices_enumerated or battery_fingerprinting_detected or ip_lookup_services_detected:
        score_javascript_risk += 5
    
    #cname_risk = 5.0 if len(cname_trackers_list) > 0 else 0.0
    third_party_ratio_num = (third_party_requests / total_requests) * 100 if total_requests > 0 else 0.0
    #score_network_risk = cname_risk + traffic_ratio_risk

    weighted_cookies_risk = score_cookies_risk * 0.45
    weighted_javascript_risk = score_javascript_risk * 0.45
    weighted_network_risk = third_party_ratio_num * 0.10

    total_accumulated_risk = weighted_cookies_risk + weighted_javascript_risk + weighted_network_risk
    web_tracking_score = max(0.0, round(100.0 - total_accumulated_risk, 1))

    third_party_percentage = f"{third_party_ratio_num:.1f}%"
    cookies_summary["total_cookies"] = total_cookies

    return {
        "status": "success",
        "audited_url": url,
        "isolated_visit_id": current_visit_id,
        "database_analyzed": "tfm_data.sqlite",
        "privacy_score": {
            "web_tracking_score": web_tracking_score,
            "breakdown_risks_accumulated": {
                "cookies_total_risk": round(score_cookies_risk, 1),
                "javascript_total_risk": round(score_javascript_risk, 1),
                "network_total_risk": round(third_party_ratio_num, 1)
            },
            "weighted_contributions_deducted": {
                "cookies_deduction": round(weighted_cookies_risk, 1),
                "javascript_deduction": round(weighted_javascript_risk, 1),
                "network_deduction": round(weighted_network_risk, 1)
            }
        },
        "volumetric_summary": {
            "total_http_requests": total_requests,
            "total_cookies": total_cookies,
            "first_party_session_count": cookies_summary["first_party_session"],
            "first_party_persistent_count": cookies_summary["first_party_persistent"],
            "third_party_session_count": cookies_summary["third_party_session"],
            "third_party_persistent_count": cookies_summary["third_party_persistent"]
        },
        "third_party_privacy_risks": {
            "first_party_requests": first_party_requests,
            "third_party_requests": third_party_requests,
            "third_party_traffic_ratio": third_party_percentage,
            "potential_trackers_domains_intercepted": list(trackers_detected_list),
            "cname_cloaking_hidden_trackers": list(cname_trackers_list),
            "detailed_lists": {
                "first_party": first_party_details,
                "trackers": trackers_details,
                "unclassified_third_party": unclassified_third_party_details
            }
        },
        "network_and_environment": {
            "user_agent": user_agent,
            "operating_system": detected_os,
            "browser": detected_browser,
            "http_accept": http_accept
        },
        "browser_environment_leak_checks": {
            "screen_size_accessed": screen_size_requested,
            "color_depth_accessed": color_depth_requested,
            "system_fonts_enumerated": font_fingerprinting_detected,
            "navigator_language_accessed": language_requested,
            "navigator_platform_accessed": platform_requested,
            "canvas_fingerprinting_detected": canvas_fingerprinting_detected,
            "webgl_fingerprinting_detected": webgl_fingerprinting_detected,
            "audio_fingerprinting_detected": audio_fingerprinting_detected,
            "hardware_peripherals_enumerated": hardware_devices_enumerated,
            "local_storage_tracking_accessed": local_storage_accessed,
            "indexed_db_storage_accessed": indexeddb_accessed,
            "battery_status_fingerprinting_detected": battery_fingerprinting_detected,
            "geolocation_api_requested": geolocation_api_accessed
        },
        "ip_privacy_risks": {
            "http_ip_lookup_api_detected": ip_lookup_services_detected,
            "webrtc_hardware_ip_leak_risk": webrtc_ip_leak_requested
        },
        "detailed_cookies_audit": {
            "summary": cookies_summary,
            "cookies_list": cookies_list
        }
    }








