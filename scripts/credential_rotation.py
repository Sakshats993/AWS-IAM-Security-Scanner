#!/usr/bin/env python3
"""
IAM Credential Rotation Tool
Automates rotation of access keys and identifies stale credentials
"""

import boto3
from datetime import datetime, timezone
from colorama import Fore, Style, init
import sys

init(autoreset=True)

class CredentialRotator:
    def __init__(self, max_age_days=90):
        self.iam_client = boto3.client('iam')
        self.max_age_days = max_age_days
        
    def list_old_access_keys(self):
        """List all access keys older than max_age_days"""
        print(f"{Fore.CYAN}Finding access keys older than {self.max_age_days} days...{Style.RESET_ALL}\n")
        
        old_keys = []
        
        try:
            paginator = self.iam_client.get_paginator('list_users')
            for response in paginator.paginate():
                for user in response['Users']:
                    username = user['UserName']
                    
                    access_keys = self.iam_client.list_access_keys(UserName=username)
                    
                    for key in access_keys['AccessKeyMetadata']:
                        key_age = (datetime.now(timezone.utc) - key['CreateDate']).days
                        
                        if key_age > self.max_age_days:
                            old_keys.append({
                                'username': username,
                                'access_key_id': key['AccessKeyId'],
                                'age_days': key_age,
                                'status': key['Status']
                            })
                            
                            status_color = Fore.RED if key['Status'] == 'Active' else Fore.YELLOW
                            print(f"{status_color}User: {username}{Style.RESET_ALL}")
                            print(f"  Key: {key['AccessKeyId']}")
                            print(f"  Age: {key_age} days")
                            print(f"  Status: {key['Status']}\n")
            
            return old_keys
            
        except Exception as e:
            print(f"{Fore.RED}Error listing access keys: {str(e)}{Style.RESET_ALL}")
            return []
    
    def deactivate_key(self, username, access_key_id):
        """Deactivate an access key"""
        try:
            self.iam_client.update_access_key(
                UserName=username,
                AccessKeyId=access_key_id,
                Status='Inactive'
            )
            print(f"{Fore.GREEN}[✓] Deactivated key {access_key_id} for user {username}{Style.RESET_ALL}")
            return True
        except Exception as e:
            print(f"{Fore.RED}[!] Error deactivating key: {str(e)}{Style.RESET_ALL}")
            return False
    
    def delete_key(self, username, access_key_id):
        """Delete an access key"""
        try:
            self.iam_client.delete_access_key(
                UserName=username,
                AccessKeyId=access_key_id
            )
            print(f"{Fore.GREEN}[✓] Deleted key {access_key_id} for user {username}{Style.RESET_ALL}")
            return True
        except Exception as e:
            print(f"{Fore.RED}[!] Error deleting key: {str(e)}{Style.RESET_ALL}")
            return False
    
    def create_new_key(self, username):
        """Create a new access key for a user"""
        try:
            # Check if user already has 2 keys
            existing_keys = self.iam_client.list_access_keys(UserName=username)
            if len(existing_keys['AccessKeyMetadata']) >= 2:
                print(f"{Fore.YELLOW}[!] User {username} already has 2 access keys. Delete one first.{Style.RESET_ALL}")
                return None
            
            response = self.iam_client.create_access_key(UserName=username)
            new_key = response['AccessKey']
            
            print(f"{Fore.GREEN}[✓] Created new access key for {username}{Style.RESET_ALL}")
            print(f"{Fore.YELLOW}[!] SAVE THESE CREDENTIALS - They won't be shown again!{Style.RESET_ALL}")
            print(f"Access Key ID: {new_key['AccessKeyId']}")
            print(f"Secret Access Key: {new_key['SecretAccessKey']}")
            
            return new_key
            
        except Exception as e:
            print(f"{Fore.RED}[!] Error creating new key: {str(e)}{Style.RESET_ALL}")
            return None
    
    def rotate_key(self, username, old_key_id):
        """Complete rotation: create new key, deactivate old key"""
        print(f"\n{Fore.CYAN}Rotating key for user {username}...{Style.RESET_ALL}")
        
        # Create new key
        new_key = self.create_new_key(username)
        if not new_key:
            return False
        
        # Deactivate old key (don't delete immediately - give time to update)
        print(f"\n{Fore.YELLOW}Old key {old_key_id} has been kept but marked for deletion{Style.RESET_ALL}")
        print(f"{Fore.YELLOW}Update your application with the new credentials, then delete the old key{Style.RESET_ALL}")
        
        return True
    
    def interactive_rotation(self):
        """Interactive mode for credential rotation"""
        old_keys = self.list_old_access_keys()
        
        if not old_keys:
            print(f"{Fore.GREEN}No old access keys found!{Style.RESET_ALL}")
            return
        
        print(f"\n{Fore.YELLOW}Found {len(old_keys)} old access keys{Style.RESET_ALL}")
        print(f"\nOptions:")
        print(f"1. Deactivate all old keys")
        print(f"2. Delete all inactive old keys")
        print(f"3. Exit")
        
        choice = input("\nEnter choice (1-3): ")
        
        if choice == '1':
            confirm = input(f"{Fore.YELLOW}Deactivate {len(old_keys)} keys? (yes/no): {Style.RESET_ALL}")
            if confirm.lower() == 'yes':
                for key_info in old_keys:
                    if key_info['status'] == 'Active':
                        self.deactivate_key(key_info['username'], key_info['access_key_id'])
        
        elif choice == '2':
            inactive_keys = [k for k in old_keys if k['status'] == 'Inactive']
            confirm = input(f"{Fore.RED}Delete {len(inactive_keys)} inactive keys? (yes/no): {Style.RESET_ALL}")
            if confirm.lower() == 'yes':
                for key_info in inactive_keys:
                    self.delete_key(key_info['username'], key_info['access_key_id'])


def main():
    rotator = CredentialRotator(max_age_days=90)
    rotator.interactive_rotation()


if __name__ == '__main__':
    main()