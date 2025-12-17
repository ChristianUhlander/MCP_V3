#!/usr/bin/env python3
"""
OWASP ZAP Manager for MCP Kali Server v4
Provides programmatic control over ZAP daemon and scanning operations.
"""

import os
import time
import json
import logging
import subprocess
import requests
from typing import Dict, Any, Optional, List
from pathlib import Path

logger = logging.getLogger(__name__)

class ZAPManager:
    """Manager class for OWASP ZAP operations."""
    
    def __init__(self, zap_path: str = "/usr/bin/zaproxy", 
                 api_host: str = "127.0.0.1",
                 api_port: int = 8090,
                 api_key: str = ""):
        self.zap_path = zap_path
        self.api_host = api_host
        self.api_port = api_port
        self.api_key = api_key
        self.base_url = f"http://{api_host}:{api_port}"
        self.process: Optional[subprocess.Popen] = None
        
    def _api_request(self, endpoint: str, params: Dict = None) -> Dict:
        """Make an API request to ZAP."""
        if params is None:
            params = {}
        if self.api_key:
            params["apikey"] = self.api_key
            
        url = f"{self.base_url}/{endpoint}"
        try:
            response = requests.get(url, params=params, timeout=30)
            return response.json()
        except requests.exceptions.ConnectionError:
            return {"error": "ZAP daemon not running or not accessible"}
        except Exception as e:
            return {"error": str(e)}
    
    def is_running(self) -> bool:
        """Check if ZAP daemon is running."""
        try:
            response = requests.get(f"{self.base_url}/JSON/core/view/version/", timeout=5)
            return response.status_code == 200
        except:
            return False
    
    def start_daemon(self, timeout: int = 120) -> Dict[str, Any]:
        """Start ZAP in daemon mode."""
        if self.is_running():
            return {"success": True, "message": "ZAP daemon already running"}
        
        try:
            cmd = [
                self.zap_path, "-daemon",
                "-host", self.api_host,
                "-port", str(self.api_port),
                "-config", "api.disablekey=true",
                "-config", "api.addrs.addr.name=.*",
                "-config", "api.addrs.addr.regex=true"
            ]
            
            self.process = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            
            start_time = time.time()
            while time.time() - start_time < timeout:
                if self.is_running():
                    return {"success": True, "message": f"ZAP daemon started on port {self.api_port}", "pid": self.process.pid}
                time.sleep(2)
            
            return {"success": False, "error": f"ZAP failed to start within {timeout} seconds"}
        except Exception as e:
            return {"success": False, "error": str(e)}
    
    def stop_daemon(self) -> Dict[str, Any]:
        """Stop ZAP daemon."""
        try:
            self._api_request("JSON/core/action/shutdown/")
            time.sleep(2)
            return {"success": True, "message": "ZAP daemon stopped"}
        except:
            if self.process:
                self.process.terminate()
            return {"success": True, "message": "ZAP daemon terminated"}
    
    def get_version(self) -> Dict[str, Any]:
        return self._api_request("JSON/core/view/version/")
    
    def spider_scan(self, target: str, max_children: int = 0, recurse: bool = True) -> Dict[str, Any]:
        params = {"url": target, "maxChildren": max_children, "recurse": str(recurse).lower()}
        return self._api_request("JSON/spider/action/scan/", params)
    
    def spider_status(self, scan_id: str = None) -> Dict[str, Any]:
        params = {"scanId": scan_id} if scan_id else {}
        return self._api_request("JSON/spider/view/status/", params)
    
    def spider_results(self, scan_id: str = None) -> Dict[str, Any]:
        params = {"scanId": scan_id} if scan_id else {}
        return self._api_request("JSON/spider/view/results/", params)
    
    def active_scan(self, target: str, recurse: bool = True, scan_policy: str = None) -> Dict[str, Any]:
        params = {"url": target, "recurse": str(recurse).lower()}
        if scan_policy:
            params["scanPolicyName"] = scan_policy
        return self._api_request("JSON/ascan/action/scan/", params)
    
    def active_scan_status(self, scan_id: str = None) -> Dict[str, Any]:
        params = {"scanId": scan_id} if scan_id else {}
        return self._api_request("JSON/ascan/view/status/", params)
    
    def get_alerts(self, base_url: str = None, start: int = 0, count: int = 100, risk_id: str = None) -> Dict[str, Any]:
        params = {"start": start, "count": count}
        if base_url:
            params["baseurl"] = base_url
        if risk_id is not None:
            params["riskId"] = risk_id
        return self._api_request("JSON/core/view/alerts/", params)
    
    def get_alerts_summary(self, base_url: str = None) -> Dict[str, Any]:
        params = {"baseurl": base_url} if base_url else {}
        return self._api_request("JSON/alert/view/alertsSummary/", params)
    
    def import_openapi(self, url: str = None, file_path: str = None, target_url: str = None) -> Dict[str, Any]:
        params = {}
        if url:
            params["url"] = url
        if file_path:
            params["file"] = file_path
        if target_url:
            params["target"] = target_url
        return self._api_request("JSON/openapi/action/importUrl/", params)
    
    def generate_report(self, output_path: str, report_type: str = "html") -> Dict[str, Any]:
        try:
            endpoints = {"html": "OTHER/core/other/htmlreport/", "xml": "OTHER/core/other/xmlreport/", 
                        "json": "OTHER/core/other/jsonreport/", "md": "OTHER/core/other/mdreport/"}
            if report_type not in endpoints:
                return {"success": False, "error": f"Unknown report type: {report_type}"}
            
            response = requests.get(f"{self.base_url}/{endpoints[report_type]}", timeout=60)
            with open(output_path, "wb") as f:
                f.write(response.content)
            return {"success": True, "message": f"Report saved to {output_path}", "path": output_path}
        except Exception as e:
            return {"success": False, "error": str(e)}
    
    def quick_scan(self, target: str, output_file: str = None) -> Dict[str, Any]:
        try:
            cmd = [self.zap_path, "-cmd", "-quickurl", target, "-quickprogress"]
            if output_file:
                cmd.extend(["-quickout", output_file])
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=1800)
            return {"success": result.returncode == 0, "stdout": result.stdout, "stderr": result.stderr, "return_code": result.returncode, "output_file": output_file}
        except subprocess.TimeoutExpired:
            return {"success": False, "error": "Quick scan timed out after 30 minutes"}
        except Exception as e:
            return {"success": False, "error": str(e)}
    
    def zapit_scan(self, target: str) -> Dict[str, Any]:
        try:
            cmd = [self.zap_path, "-cmd", "-zapit", target]
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
            return {"success": result.returncode == 0, "stdout": result.stdout, "stderr": result.stderr, "return_code": result.returncode}
        except subprocess.TimeoutExpired:
            return {"success": False, "error": "ZAPit scan timed out"}
        except Exception as e:
            return {"success": False, "error": str(e)}
    
    def full_scan(self, target: str, spider_timeout: int = 300, scan_timeout: int = 1800) -> Dict[str, Any]:
        results = {"target": target, "spider": {}, "active_scan": {}, "alerts": {}, "summary": {}}
        try:
            if not self.is_running():
                start_result = self.start_daemon()
                if not start_result.get("success"):
                    return start_result
                time.sleep(5)
            
            spider_result = self.spider_scan(target)
            if "error" in spider_result:
                return spider_result
            
            scan_id = spider_result.get("scan", "0")
            start_time = time.time()
            while time.time() - start_time < spider_timeout:
                status = self.spider_status(scan_id)
                if int(status.get("status", 0)) >= 100:
                    break
                time.sleep(5)
            
            spider_urls = self.spider_results(scan_id)
            results["spider"] = {"urls_found": len(spider_urls.get("results", [])), "results": spider_urls}
            
            ascan_result = self.active_scan(target)
            if "error" not in ascan_result:
                scan_id = ascan_result.get("scan", "0")
                start_time = time.time()
                while time.time() - start_time < scan_timeout:
                    status = self.active_scan_status(scan_id)
                    if int(status.get("status", 0)) >= 100:
                        break
                    time.sleep(10)
                results["active_scan"] = {"status": "completed"}
            
            results["alerts"] = self.get_alerts(target)
            results["summary"] = self.get_alerts_summary(target)
            results["success"] = True
            return results
        except Exception as e:
            results["success"] = False
            results["error"] = str(e)
            return results

_zap_manager: Optional[ZAPManager] = None

def get_zap_manager() -> ZAPManager:
    global _zap_manager
    if _zap_manager is None:
        _zap_manager = ZAPManager()
    return _zap_manager
