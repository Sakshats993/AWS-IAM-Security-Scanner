#!/usr/bin/env python3
"""
IAM Remediation Tool
Automated remediation for common IAM misconfigurations
"""

import boto3
import json
from colorama import Fore, Style, init

init(autoreset=True)

class IAMRemediator:
    def __init__(self, dry_run=True):
        self.iam_client = boto3.client('iam')
        self.dry_run = dry_run
        
    def enable_mfa_notification(self):
        """Send notifications to users without MFA"""
        # This would integrate with SNS/SES to notify users
        print(f"{Fore.CYAN}[*] MFA notification feature - integrate with SNS/SES{Style.RESET_ALL}")
    
    def remove_unused_users(self, max_inactive_days=90):
        """Remove or disable users inactive for X days"""
        print(f"{Fore.CYAN}[*] Finding inactive users...{Style.RESET_ALL}")
        
        # This would use credential report to find inactive users
        # and either delete them or remove their permissions
        
    def attach_mfa_enforcement_policy(self):
        """Attach a policy requiring MFA for all actions"""
        mfa_policy = {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Sid": "DenyAllExceptListedIfNoMFA",
                    "Effect": "Deny",
                    "NotAction": [
                        "iam:CreateVirtualMFADevice",
                        "iam:EnableMFADevice",
                        "iam:GetUser",
                        "iam:ListMFADevices",
                        "iam:ListVirtualMFADevices",
                        "iam:ResyncMFADevice",
                        "sts:GetSessionToken"
                    ],
                    "Resource": "*",
                    "Condition": {
                        "BoolIfExists": {
                            "aws:MultiFactorAuthPresent": "false"
                        }
                    }
                }
            ]
        }
        
        policy_name = "EnforceMFA"
        
        if self.dry_run:
            print(f"{Fore.YELLOW}[DRY RUN] Would create MFA enforcement policy{Style.RESET_ALL}")
            print(json.dumps(mfa_policy, indent=2))
        else:
            try:
                response = self.iam_client.create_policy(
                    PolicyName=policy_name,
                    PolicyDocument=json.dumps(mfa_policy),
                    Description="Requires MFA for all API operations"
                )
                print(f"{Fore.GREEN}[✓] Created MFA enforcement policy: {response['Policy']['Arn']}{Style.RESET_ALL}")
            except self.iam_client.exceptions.EntityAlreadyExistsException:
                print(f"{Fore.YELLOW}[!] MFA policy already exists{Style.RESET_ALL}")
            except Exception as e:
                print(f"{Fore.RED}[!] Error creating policy: {str(e)}{Style.RESET_ALL}")
    
    def restrict_overly_broad_policy(self, policy_arn):
        """Create a new restricted version of an overly broad policy"""
        # This would analyze the policy and create a more restrictive version
        print(f"{Fore.CYAN}[*] Analyzing policy {policy_arn}...{Style.RESET_ALL}")
        
    def delete_inline_policies(self, resource_type, resource_name):
        """Delete inline policies from a user/role/group"""
        if self.dry_run:
            print(f"{Fore.YELLOW}[DRY RUN] Would delete inline policies from {resource_type} {resource_name}{Style.RESET_ALL}")
        else:
            try:
                if resource_type == 'user':
                    policies = self.iam_client.list_user_policies(UserName=resource_name)
                    for policy_name in policies['PolicyNames']:
                        self.iam_client.delete_user_policy(
                            UserName=resource_name,
                            PolicyName=policy_name
                        )
                        print(f"{Fore.GREEN}[✓] Deleted inline policy {policy_name}{Style.RESET_ALL}")
                        
            except Exception as e:
                print(f"{Fore.RED}[!] Error deleting inline policies: {str(e)}{Style.RESET_ALL}")


def main():
    print(f"{Fore.CYAN}IAM Remediation Tool{Style.RESET_ALL}")
    print(f"{Fore.YELLOW}Running in DRY RUN mode by default{Style.RESET_ALL}\n")
    
    remediator = IAMRemediator(dry_run=True)
    remediator.attach_mfa_enforcement_policy()


if __name__ == '__main__':
    main()