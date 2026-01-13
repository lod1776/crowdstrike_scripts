#!/usr/bin/env python3
"""
File: falcon-container-sensor-pull.py
Description: Python script to copy Falcon DaemonSet Sensor, Container Sensor, 
             Kubernetes Admission Controller or Kubernetes Protection Agent images 
             from CrowdStrike Container Registry.
"""

import argparse
import base64
import json
import os
import re
import subprocess
import sys
import tempfile
from typing import Optional, List, Tuple
from urllib.parse import urlencode
import requests

VERSION = "1.10.1"

# Valid sensor types
VALID_SENSOR_TYPES = [
    "falcon-container",
    "falcon-container-regional",
    "falcon-sensor",
    "falcon-sensor-regional",
    "falcon-kac",
    "falcon-kac-regional",
    "falcon-snapshot",
    "falcon-imageanalyzer",
    "kpagent",
    "fcs",
    "falcon-jobcontroller",
    "falcon-registryassessmentexecutor"
]

# Cloud region mapping
CLOUD_REGIONS = {
    "us-1": "api.crowdstrike.com",
    "us-2": "api.us-2.crowdstrike.com",
    "eu-1": "api.eu-1.crowdstrike.com",
    "us-gov-1": "api.laggar.gcw.crowdstrike.com",
    "us-gov-2": "api.us-gov-2.crowdstrike.mil"
}

# Registry mapping
REGISTRY_MAP = {
    "us-1": "registry.crowdstrike.com",
    "us-2": "registry.crowdstrike.com",
    "eu-1": "registry.crowdstrike.com",
    "us-gov-1": "registry.laggar.gcw.crowdstrike.com",
    "us-gov-2": "registry.us-gov-2.crowdstrike.mil"
}


class FalconSensorPull:
    def __init__(self, args):
        self.args = args
        self.falcon_cloud = (args.region or os.getenv('FALCON_CLOUD', 'us-1')).lower()
        self.falcon_client_id = args.client_id or os.getenv('FALCON_CLIENT_ID')
        self.falcon_client_secret = args.client_secret or os.getenv('FALCON_CLIENT_SECRET')
        self.falcon_cid = args.cid or os.getenv('FALCON_CID')
        self.sensor_version = (args.version or os.getenv('SENSOR_VERSION', '')).lower()
        self.sensor_platform = (args.platform or os.getenv('SENSOR_PLATFORM', '')).lower()
        self.sensor_type = args.type or os.getenv('SENSOR_TYPE', 'falcon-container')
        self.copy_destination = (args.copy or '').lower()
        self.container_tool = (args.runtime or '').lower()
        self.build_stage = args.internal_build_stage or 'release'
        self.allow_legacy_curl = args.allow_legacy_curl
        
        # Derived attributes
        self.cs_registry = REGISTRY_MAP.get(self.falcon_cloud)
        self.cs_cloud = None
        self.oauth_token = None
        self.art_username = None
        self.art_password = None
        self.registry_opts = None
        self.repository = None
        self.image_name = None
        self.repository_name = None
        self.registry_type = "container-security"
        
    def die(self, message: str):
        """Print error message and exit."""
        print(f"Fatal error: {message}", file=sys.stderr)
        sys.exit(1)
        
    def deprecated(self, message: str):
        """Print deprecation warning."""
        print(f"WARNING: {message} is deprecated and will be removed in a future release")
        
    def get_cs_cloud(self) -> str:
        """Get the CrowdStrike cloud API endpoint."""
        if self.falcon_cloud not in CLOUD_REGIONS:
            self.die(f"Unrecognized region option: {self.falcon_cloud}")
        return CLOUD_REGIONS[self.falcon_cloud]
        
    def validate_inputs(self):
        """Validate required inputs."""
        if not self.falcon_client_id:
            self.die("FALCON_CLIENT_ID is not configured!")
        if not self.falcon_client_secret:
            self.die("FALCON_CLIENT_SECRET is not configured!")
            
        if self.sensor_type not in VALID_SENSOR_TYPES:
            self.die(f"Unrecognized sensor type: {self.sensor_type}\n"
                    f"Valid values are: {', '.join(VALID_SENSOR_TYPES)}")
                    
        if self.build_stage not in ['release', 'stage']:
            self.die(f"Unrecognized sensor build stage: {self.build_stage}\n"
                    "Valid values are [release|stage]")
                    
        # Deprecation warnings
        if self.sensor_type == "falcon-sensor-regional":
            print("WARNING: Use 'falcon-sensor' for the new unified sensor image as "
                  "the regional sensor images will eventually be EOL.")
        elif self.sensor_type == "falcon-container-regional":
            print("WARNING: Use 'falcon-container' for the new unified container image as "
                  "the regional container images will eventually be EOL.")
        elif self.sensor_type == "falcon-kac-regional":
            print("WARNING: Use 'falcon-kac' for the new unified KAC image as "
                  "the regional KAC images will eventually be EOL.")
                  
    def get_oauth_token(self) -> str:
        """Obtain OAuth token from CrowdStrike API."""
        self.cs_cloud = self.get_cs_cloud()
        url = f"https://{self.cs_cloud}/oauth2/token"
        
        data = {
            'client_id': self.falcon_client_id,
            'client_secret': self.falcon_client_secret
        }
        
        headers = {
            'Content-Type': 'application/x-www-form-urlencoded; charset=utf-8',
            'User-Agent': f'crowdstrike-falcon-script/{VERSION}'
        }
        
        try:
            response = requests.post(url, data=data, headers=headers)
            response.raise_for_status()
            
            # Check for region hint
            region_hint = response.headers.get('x-cs-region', '').lower()
            if region_hint and region_hint != self.falcon_cloud:
                self.falcon_cloud = region_hint
                self.cs_registry = REGISTRY_MAP.get(self.falcon_cloud)
                
            token = response.json().get('access_token')
            if not token:
                self.die("Unable to obtain CrowdStrike Falcon OAuth Token. "
                        "Double check your credentials and/or ensure you set the correct cloud region.")
            return token
            
        except requests.exceptions.RequestException as e:
            self.die(f"Failed to obtain OAuth token: {e}")
            
    def get_cid(self) -> Tuple[str, str]:
        """Get CID with and without checksum."""
        if self.falcon_cid:
            cid_with_checksum = self.falcon_cid
        else:
            url = f"https://{self.cs_cloud}/sensors/queries/installers/ccid/v1"
            headers = {'Authorization': f'Bearer {self.oauth_token}'}
            
            try:
                response = requests.get(url, headers=headers)
                response.raise_for_status()
                result = response.json()
                
                if 'resources' in result and result['resources']:
                    cid_with_checksum = result['resources'][0]
                else:
                    self.die(f"Failed to retrieve CID. Ensure the correct API Scopes are assigned: "
                            f"{self.display_api_scopes()}")
                            
            except requests.exceptions.RequestException as e:
                self.die(f"Failed to retrieve CID: {e}")
                
        cid = cid_with_checksum.split('-')[0].lower()
        return cid, cid_with_checksum
        
    def display_api_scopes(self) -> str:
        """Display required API scopes for sensor type."""
        scope_map = {
            'falcon-sensor': 'Sensor Download [read], Falcon Images Download [read]',
            'falcon-sensor-regional': 'Sensor Download [read], Falcon Images Download [read]',
            'falcon-container': 'Sensor Download [read], Falcon Images Download [read]',
            'falcon-container-regional': 'Sensor Download [read], Falcon Images Download [read]',
            'falcon-kac': 'Sensor Download [read], Falcon Images Download [read]',
            'falcon-kac-regional': 'Sensor Download [read], Falcon Images Download [read]',
            'falcon-imageanalyzer': 'Sensor Download [read], Falcon Images Download [read]',
            'falcon-jobcontroller': 'Sensor Download [read], Falcon Images Download [read]',
            'falcon-registryassessmentexecutor': 'Sensor Download [read], Falcon Images Download [read]',
            'kpagent': 'Sensor Download [read], Falcon Images Download [read], Kubernetes Protection [read]',
            'falcon-snapshot': 'Sensor Download [read], Snapshot Scanner Image Download [read]',
            'fcs': 'Sensor Download [read], Infrastructure as Code [read]'
        }
        return scope_map.get(self.sensor_type, 'Unknown sensor type')
        
    def setup_registry_config(self):
        """Set up registry configuration based on sensor type."""
        cid, cid_with_checksum = self.get_cid()
        
        self.art_username = f"fc-{cid}"
        self.image_name = "falcon-sensor"
        self.repository_name = f"{self.build_stage}/falcon-sensor"
        self.registry_type = "container-security"
        
        # Configure based on sensor type
        if self.sensor_type == "falcon-container":
            self.image_name = "falcon-container"
            self.repository_name = f"{self.build_stage}/falcon-container"
            self.registry_opts = "falcon-container"
        elif self.sensor_type == "falcon-container-regional":
            self.image_name = "falcon-sensor"
            self.repository_name = f"{self.build_stage}/falcon-sensor"
            self.registry_opts = self._get_regional_path("falcon-container")
        elif self.sensor_type == "falcon-sensor":
            self.registry_opts = "falcon-sensor"
        elif self.sensor_type == "falcon-sensor-regional":
            self.registry_opts = self._get_regional_path("falcon-sensor")
        elif self.sensor_type == "falcon-kac":
            self.image_name = "falcon-kac"
            self.repository_name = f"{self.build_stage}/falcon-kac"
            self.registry_opts = "falcon-kac"
        elif self.sensor_type == "falcon-kac-regional":
            self.image_name = "falcon-kac"
            self.repository_name = f"{self.build_stage}/falcon-kac"
            self.registry_opts = self._get_regional_path("falcon-kac")
        elif self.sensor_type == "falcon-snapshot":
            self.art_username = f"fs-{cid}"
            self.image_name = "cs-snapshotscanner"
            self.repository_name = f"{self.build_stage}/cs-snapshotscanner"
            self.registry_type = "snapshots"
            self.registry_opts = self._get_regional_path("falcon-snapshot")
        elif self.sensor_type == "falcon-imageanalyzer":
            self.image_name = "falcon-imageanalyzer"
            self.repository_name = f"{self.build_stage}/falcon-imageanalyzer"
            self.registry_opts = self._get_regional_path("falcon-imageanalyzer")
        elif self.sensor_type == "kpagent":
            self.art_username = f"kp-{cid}"
            self.image_name = "kpagent"
            self.repository_name = "kpagent"
            self.registry_type = "kubernetes-protection"
            self.registry_opts = "kubernetes_protection"
        elif self.sensor_type == "fcs":
            self.art_username = f"fh-{cid}"
            self.image_name = "fcs"
            self.repository_name = f"{self.build_stage}/cs-fcs"
            self.registry_type = "iac"
            self.registry_opts = self._get_regional_path("fcs")
        elif self.sensor_type == "falcon-jobcontroller":
            self.image_name = "falcon-jobcontroller"
            self.repository_name = f"{self.build_stage}/falcon-jobcontroller"
            self.registry_opts = self._get_selfhosted_path("falcon-selfhostedregistryassessment")
        elif self.sensor_type == "falcon-registryassessmentexecutor":
            self.image_name = "falcon-registryassessmentexecutor"
            self.repository_name = f"{self.build_stage}/falcon-registryassessmentexecutor"
            self.registry_opts = self._get_selfhosted_path("falcon-selfhostedregistryassessment")
            
        self.repository = f"{self.cs_registry}/{self.registry_opts}/{self.repository_name}"
        
        return cid, cid_with_checksum
        
    def _get_regional_path(self, base_path: str) -> str:
        """Get regional path for sensor type."""
        if self.falcon_cloud == "us-gov-1":
            return f"{base_path}/gov1"
        elif self.falcon_cloud == "us-gov-2":
            return f"{base_path}/gov2"
        else:
            return f"{base_path}/{self.falcon_cloud}"
            
    def _get_selfhosted_path(self, base_path: str) -> str:
        """Get self-hosted registry path."""
        if self.falcon_cloud == "us-gov-1":
            return f"{base_path}/gov1"
        elif self.falcon_cloud == "us-gov-2":
            return f"{base_path}/gov2"
        else:
            return base_path
            
    def get_registry_token(self) -> str:
        """Get registry bearer token."""
        url = (f"https://{self.cs_registry}/v2/token?"
               f"={self.art_username}&scope=repository:{self.registry_opts}/"
               f"{self.repository_name}:pull&service={self.cs_registry}")
               
        try:
            response = requests.get(url, auth=(self.art_username, self.art_password))
            response.raise_for_status()
            token = response.json().get('token')
            if not token:
                self.die("Failed to retrieve the registry bearer token.")
            return token
        except requests.exceptions.RequestException as e:
            self.die(f"Failed to get registry token: {e}")
            
    def get_docker_api_token(self) -> str:
        """Get Docker API token for registry access."""
        headers = {'Authorization': f'Bearer {self.oauth_token}'}
        
        if self.sensor_type == "kpagent":
            url = (f"https://{self.cs_cloud}/{self.registry_type}/entities/integration/agent/v1?"
                   "cluster_name=clustername&is_self_managed_cluster=true")
            try:
                response = requests.get(url, headers=headers)
                response.raise_for_status()
                result = response.json()
                
                # Parse dockerAPIToken from response
                if 'resources' in result and result['resources']:
                    token = result['resources'][0].get('dockerAPIToken')
                    if token:
                        return token
            except requests.exceptions.RequestException as e:
                self.die(f"Failed to get Docker API token: {e}")
        else:
            url = f"https://{self.cs_cloud}/{self.registry_type}/entities/image-registry-credentials/v1"
            try:
                response = requests.get(url, headers=headers)
                response.raise_for_status()
                result = response.json()
                
                if 'resources' in result and result['resources']:
                    token = result['resources'][0].get('token')
                    if token:
                        return token
            except requests.exceptions.RequestException as e:
                self.die(f"Failed to get Docker API token: {e}")
                
        self.die(f"Failed to retrieve the CrowdStrike registry password.\n"
                f"Ensure the following:\n"
                f"  - Correct API Scopes assigned for sensor type: {self.sensor_type}\n"
                f"        - {self.display_api_scopes()}\n"
                f"  - Cloud Security is enabled in your tenant.")
                
    def fetch_tags(self) -> dict:
        """Fetch available tags from registry."""
        registry_bearer = self.get_registry_token()
        url = f"https://{self.cs_registry}/v2/{self.registry_opts}/{self.repository_name}/tags/list"
        headers = {'Authorization': f'Bearer {registry_bearer}'}
        
        try:
            response = requests.get(url, headers=headers)
            response.raise_for_status()
            return response.json()
        except requests.exceptions.RequestException as e:
            self.die(f"Failed to fetch tags: {e}")
            
    def format_tags(self, tags_data: dict) -> List[str]:
        """Format and sort tags based on sensor type."""
        tags = tags_data.get('tags', [])
        
        if self.sensor_type in ["kpagent", "falcon-snapshot", "falcon-imageanalyzer", 
                                "fcs", "falcon-jobcontroller", "falcon-registryassessmentexecutor"]:
            # Version-based sorting
            version_tags = []
            for tag in tags:
                match = re.match(r'(\d+)\.(\d+)\.(\d+)', tag)
                if match:
                    version_tags.append((int(match.group(1)), int(match.group(2)), 
                                       int(match.group(3)), tag))
            version_tags.sort()
            return [tag for _, _, _, tag in version_tags]
        else:
            # Platform-based filtering
            filtered = []
            for tag in tags:
                if 'sha256' in tag or 'arm64' in tag or 'amd64' in tag:
                    continue
                if self.sensor_platform:
                    if self.sensor_platform in tag:
                        filtered.append(tag)
                elif 'x86_64' not in tag and 'aarch64' not in tag:
                    filtered.append(tag)
                else:
                    filtered.append(tag)
            return filtered
            
    def list_tags(self):
        """List all available tags."""
        tags_data = self.fetch_tags()
        formatted_tags = self.format_tags(tags_data)
        
        result = {
            "name": self.image_name,
            "repository": self.repository,
            "tags": formatted_tags
        }
        print(json.dumps(result, indent=2))
        
    def match_sensor_version(self, requested_version: Optional[str] = None) -> str:
        """Match sensor version with smart version matching."""
        tags_data = self.fetch_tags()
        all_tags = self.format_tags(tags_data)
        
        if not requested_version:
            # Return latest version
            if all_tags:
                return sorted(all_tags, key=lambda x: [int(n) for n in re.findall(r'\d+', x)])[-1]
            else:
                self.die("No tags available")
                
        # Try exact match with version prefix
        pattern = f"^{re.escape(requested_version)}[.-]"
        matches = [tag for tag in all_tags if re.match(pattern, tag)]
        
        if matches:
            return sorted(matches, key=lambda x: [int(n) for n in re.findall(r'\d+', x)])[-1]
            
        # Try partial version match
        dot_count = requested_version.count('.')
        
        if dot_count in [0, 1]:
            pattern = f"^{re.escape(requested_version)}\\."
            matches = [tag for tag in all_tags if re.match(pattern, tag)]
        else:
            matches = [tag for tag in all_tags if tag.startswith(requested_version)]
            
        if matches:
            return sorted(matches, key=lambda x: [int(n) for n in re.findall(r'\d+', x)])[-1]
            
        self.die(f"No sensor version found matching: {requested_version}\n\n"
                f"Available versions can be listed with: --list-tags -t {self.sensor_type}\n\n"
                f"Tips for version matching:\n"
                f"  - Use exact version: -v 7.31.0\n"
                f"  - Use partial version: -v 7.31 (matches latest 7.31.x)\n"
                f"  - Use major version: -v 7 (matches latest 7.x.x)\n"
                f"  - Omit -v flag to get the latest available version")
                
    def detect_container_tool(self) -> str:
        """Detect available container tool."""
        for tool in ['docker', 'podman', 'skopeo']:
            try:
                subprocess.run([tool, '--version'], capture_output=True, check=True)
                return tool
            except (subprocess.CalledProcessError, FileNotFoundError):
                continue
        self.die("No container runtime tool found. Please install either Docker, Podman, or Skopeo.")
        
    def platform_override(self) -> str:
        """Convert platform architecture to container format."""
        if self.sensor_platform == 'x86_64':
            return 'amd64'
        elif self.sensor_platform == 'aarch64':
            return 'arm64'
        else:
            self.die(f"Unrecognized platform option: {self.sensor_platform}")
            
    def is_multi_arch(self, image_path: str) -> bool:
        """Check if image is multi-architecture."""
        try:
            if 'skopeo' in self.container_tool:
                result = subprocess.run(
                    [self.container_tool, 'inspect', f'docker://{image_path}', '--raw'],
                    capture_output=True, text=True, check=True
                )
            else:
                result = subprocess.run(
                    [self.container_tool, 'manifest', 'inspect', image_path],
                    capture_output=True, text=True, check=True
                )
            manifest = json.loads(result.stdout)
            return 'manifests' in manifest
        except (subprocess.CalledProcessError, json.JSONDecodeError):
            return False
            
    def container_login(self):
        """Login to container registry."""
        try:
            process = subprocess.Popen(
                [self.container_tool, 'login', '--username', self.art_username, 
                 self.cs_registry, '--password-stdin'],
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, 
                stderr=subprocess.PIPE, text=True
            )
            stdout, stderr = process.communicate(input=self.art_password)
            
            if process.returncode != 0:
                self.die(f"{self.container_tool} login failed. Error: {stderr}")
        except Exception as e:
            self.die(f"Container login failed: {e}")
            
    def pull_image(self, image_path: str, platform: Optional[str] = None):
        """Pull container image."""
        cmd = [self.container_tool, 'pull']
        if platform:
            cmd.extend(['--platform', platform])
        cmd.append(image_path)
        
        try:
            subprocess.run(cmd, check=True)
        except subprocess.CalledProcessError as e:
            self.die(f"Failed to pull image: {e}")
            
    def copy_image(self, source: str, destination: str, multi_arch: bool = False):
        """Copy image to destination registry."""
        try:
            if multi_arch:
                if 'skopeo' in self.container_tool:
                    subprocess.run(
                        [self.container_tool, 'copy', '--all', 
                         f'docker://{source}', f'docker://{destination}'],
                        check=True
                    )
                elif 'podman' in self.container_tool:
                    subprocess.run(
                        [self.container_tool, 'manifest', 'create', '--all', 
                         destination, source],
                        capture_output=True, check=True
                    )
                    subprocess.run(
                        [self.container_tool, 'manifest', 'push', '--all', destination],
                        check=True
                    )
                    subprocess.run(
                        [self.container_tool, 'manifest', 'rm', destination],
                        capture_output=True, check=True
                    )
                elif 'docker' in self.container_tool:
                    # Check for buildx
                    try:
                        subprocess.run(
                            [self.container_tool, 'buildx', 'version'],
                            capture_output=True, check=True
                        )
                    except subprocess.CalledProcessError:
                        self.die("Docker buildx is not installed/enabled. "
                                "Please install/enable buildx before continuing.")
                    subprocess.run(
                        [self.container_tool, 'buildx', 'imagetools', 'create',
                         '--tag', destination, source],
                        check=True
                    )
            else:
                subprocess.run(
                    [self.container_tool, 'tag', source, destination],
                    check=True
                )
                subprocess.run(
                    [self.container_tool, 'push', destination],
                    check=True
                )
        except subprocess.CalledProcessError as e:
            self.die(f"Failed to copy image: {e}")
            
    def get_pull_token(self) -> str:
        """Generate Kubernetes pull token."""
        auth_string = f"{self.art_username}:{self.art_password}"
        auth_b64 = base64.b64encode(auth_string.encode()).decode()
        
        pull_secret = {
            "auths": {
                self.cs_registry: {
                    "auth": auth_b64
                }
            }
        }
        
        return base64.b64encode(json.dumps(pull_secret).encode()).decode()
        
    def run(self):
        """Main execution flow."""
        self.validate_inputs()
        
        # Get OAuth token
        self.oauth_token = self.get_oauth_token()
        
        # Setup registry configuration
        cid, cid_with_checksum = self.setup_registry_config()
        
        # Handle special flags
        if self.args.get_cid:
            if self.sensor_type == "kpagent":
                print(cid)
            else:
                print(cid_with_checksum)
            return
            
        # Get Docker API token
        self.art_password = self.get_docker_api_token()
        
        if self.args.dump_credentials:
            print(f"CS Registry Username: {self.art_username}")
            print(f"CS Registry Password: {self.art_password}")
            return
            
        if self.args.get_pull_token:
            print(self.get_pull_token())
            return
            
        if self.args.list_tags:
            self.list_tags()
            return
            
        # Detect or validate container tool
        if not self.container_tool:
            self.container_tool = self.detect_container_tool()
        elif self.container_tool not in ['docker', 'podman', 'skopeo']:
            self.die(f"Unrecognized container runtime: {self.container_tool}")
            
        # Validate skopeo requirements
        if 'skopeo' in self.container_tool and not self.copy_destination and not self.args.get_image_path:
            self.die("-c, --copy <REGISTRY/NAMESPACE> must also be set when using skopeo as a runtime")
            
        # Match sensor version
        latest_sensor = self.match_sensor_version(self.sensor_version)
        full_image_path = f"{self.repository}:{latest_sensor}"
        
        if self.args.get_image_path:
            print(full_image_path)
            return
            
        # Validate copy options
        if self.args.copy_omit_image_name and not self.copy_destination:
            self.die("--copy-omit-image-name requires -c, --copy to be specified")
        if self.args.copy_custom_tag and not self.copy_destination:
            self.die("--copy-custom-tag requires --copy to be specified")
            
        # Print settings
        print("Using the following settings:")
        print(f"Falcon Region:   {self.cs_cloud}")
        print(f"Falcon Registry: {self.cs_registry}")
        
        # Login to registry
        self.container_login()
        
        # Construct destination path
        if self.copy_destination:
            if self.args.copy_custom_tag:
                tag = self.args.copy_custom_tag
            else:
                tag = latest_sensor
                
            if self.args.copy_omit_image_name:
                copy_path = f"{self.copy_destination}:{tag}"
            else:
                copy_path = f"{self.copy_destination}/{self.image_name}:{tag}"
        else:
            copy_path = None
            
        # Handle multi-arch images
        if self.is_multi_arch(full_image_path):
            if self.sensor_platform:
                if 'skopeo' in self.container_tool:
                    subprocess.run(
                        [self.container_tool, 'copy', 
                         '--override-arch', self.platform_override(),
                         '--override-os', 'linux',
                         f'docker://{full_image_path}', f'docker://{copy_path}'],
                        check=True
                    )
                else:
                    pf_override = f"linux/{self.platform_override()}"
                    self.pull_image(full_image_path, pf_override)
                    if copy_path:
                        self.copy_image(full_image_path, copy_path, False)
            else:
                if copy_path:
                    self.copy_image(full_image_path, copy_path, True)
                else:
                    self.die("Pulling multi-arch images locally is not supported.\n\n"
                            "You can either:\n"
                            "    - Pull a specific platform from the multi-arch image using the -p, --platform flag\n"
                            "    - Copy the multi-arch image to a registry using the -c, --copy flag")
        else:
            # Handle non-multi-arch images
            if 'skopeo' in self.container_tool:
                subprocess.run(
                    [self.container_tool, 'copy',
                     f'docker://{full_image_path}', f'docker://{copy_path}'],
                    check=True
                )
            else:
                self.pull_image(full_image_path)
                if copy_path:
                    self.copy_image(full_image_path, copy_path, False)
                    
        if copy_path:
            print(f"Image copied to: {copy_path}")


def main(event=None):
    """
    Main function that can be called from Tines or command line.
    
    Args:
        event: Optional event dictionary from Tines containing configuration
    """
    # If called from Tines with an event, use event data instead of CLI args
    if event:
        # Create a mock args object from event data
        class Args:
            def __init__(self, event_data):
                self.client_id = event_data.get('client_id') or event_data.get('FALCON_CLIENT_ID')
                self.client_secret = event_data.get('client_secret') or event_data.get('FALCON_CLIENT_SECRET')
                self.cid = event_data.get('cid') or event_data.get('FALCON_CID')
                self.region = event_data.get('region') or event_data.get('FALCON_CLOUD', 'us-1')
                self.copy = event_data.get('copy')
                self.version = event_data.get('version') or event_data.get('SENSOR_VERSION')
                self.platform = event_data.get('platform') or event_data.get('SENSOR_PLATFORM')
                self.type = event_data.get('type') or event_data.get('SENSOR_TYPE', 'falcon-container')
                self.runtime = event_data.get('runtime') or event_data.get('CONTAINER_TOOL')
                self.dump_credentials = event_data.get('dump_credentials', False)
                self.copy_omit_image_name = event_data.get('copy_omit_image_name', False)
                self.copy_custom_tag = event_data.get('copy_custom_tag')
                self.get_image_path = event_data.get('get_image_path', False)
                self.get_pull_token = event_data.get('get_pull_token', False)
                self.get_cid = event_data.get('get_cid', False)
                self.list_tags = event_data.get('list_tags', False)
                self.allow_legacy_curl = event_data.get('allow_legacy_curl', False)
                self.internal_build_stage = event_data.get('internal_build_stage', 'release')
        
        args = Args(event)
    else:
        # Standard CLI argument parsing
        parser = argparse.ArgumentParser(
            description=f'Falcon Container Sensor Pull Script v{VERSION}',
            formatter_class=argparse.RawDescriptionHelpFormatter
        )
        
        # Required flags
        parser.add_argument('-u', '--client-id', 
                           help='Falcon API OAUTH Client ID')
        parser.add_argument('-s', '--client-secret',
                           help='Falcon API OAUTH Client Secret')
        
        # Optional flags
        parser.add_argument('-f', '--cid',
                           help='Falcon Customer ID')
        parser.add_argument('-r', '--region',
                           choices=['us-1', 'us-2', 'eu-1', 'us-gov-1', 'us-gov-2'],
                           help='Falcon Cloud Region (Default: us-1)')
        parser.add_argument('-c', '--copy',
                           help='Registry to copy the image to, e.g., myregistry.com/mynamespace')
        parser.add_argument('-v', '--version',
                           help='Specify sensor version to retrieve from the registry')
        parser.add_argument('-p', '--platform',
                           choices=['x86_64', 'aarch64'],
                           help='Specify sensor platform to retrieve')
        parser.add_argument('-t', '--type',
                           choices=VALID_SENSOR_TYPES,
                           help='Specify which sensor to download (Default: falcon-container)')
        parser.add_argument('--runtime',
                           choices=['docker', 'podman', 'skopeo'],
                           help='Use a different container runtime (Default: docker)')
        parser.add_argument('--dump-credentials', action='store_true',
                           help='Print registry credentials to stdout')
        parser.add_argument('--copy-omit-image-name', action='store_true',
                           help='Omit the image name from the destination path when copying (requires -c)')
        parser.add_argument('--copy-custom-tag',
                           help='Use custom tag when copying image (requires -c)')
        parser.add_argument('--get-image-path', action='store_true',
                           help='Get the full image path including the registry, repository, and latest tag')
        parser.add_argument('--get-pull-token', action='store_true',
                           help='Get the pull token for Kubernetes')
        parser.add_argument('--get-cid', action='store_true',
                           help='Get the CID assigned to the API Credentials')
        parser.add_argument('--list-tags', action='store_true',
                           help='List all tags available for the selected sensor type and platform')
        parser.add_argument('--allow-legacy-curl', action='store_true',
                           help='Allow the script to run with an older version of curl')
        
        # Internal flags
        parser.add_argument('--internal-build-stage',
                           choices=['release', 'stage'],
                           help='(Internal only) Falcon Build Stage')
        
        args = parser.parse_args()
    
    try:
        puller = FalconSensorPull(args)
        puller.run()
        
        # Return result for Tines if called from Tines
        if event:
            return {"status": "success", "message": "Operation completed successfully"}
    except KeyboardInterrupt:
        print("\nOperation cancelled by user", file=sys.stderr)
        if event:
            return {"status": "error", "message": "Operation cancelled by user"}
        sys.exit(1)
    except Exception as e:
        error_msg = f"Unexpected error: {e}"
        print(error_msg, file=sys.stderr)
        if event:
            return {"status": "error", "message": str(e)}
        sys.exit(1)


if __name__ == '__main__':
    main()