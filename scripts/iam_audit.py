#!/usr/bin/env python3
"""
AWS IAM Security Audit Tool
Identifies common IAM misconfigurations and security risks
"""

import boto3
import json
import yaml
from datetime import datetime, timedelta, timezone
from collections import defaultdict
from tabulate import tabulate
from colorama import Fore, Style, init
import sys

init(autoreset=True)

class IAMAuditor:
    def __init__(self, config_path='config/audit_config.yaml'):
        """Initialize the IAM Auditor"""
        with open(config_path, 'r') as f:
            self.config = yaml.safe_load(f)
        
        self.iam_client = boto3.client('iam')
        self.sts_client = boto3.client('sts')
        self.findings = defaultdict(list)
        self.stats = {
            'CRITICAL': 0,
            'HIGH': 0,
            'MEDIUM': 0,
            'LOW': 0
        }
        
    def get_account_id(self):
        """Get current AWS account ID"""
        return self.sts_client.get_caller_identity()['Account']
    
    def check_root_mfa(self):
        """Check if root account has MFA enabled"""
        print(f"\n{Fore.CYAN}[*] Checking Root Account MFA...{Style.RESET_ALL}")
        
        try:
            summary = self.iam_client.get_account_summary()
            account_mfa_enabled = summary['SummaryMap'].get('AccountMFAEnabled', 0)
            
            if account_mfa_enabled == 0:
                self.add_finding(
                    'CRITICAL',
                    'Root Account MFA',
                    'Root account does not have MFA enabled',
                    'Enable MFA on root account immediately',
                    'Root'
                )
                return False
            else:
                print(f"{Fore.GREEN}[✓] Root account has MFA enabled{Style.RESET_ALL}")
                return True
        except Exception as e:
            print(f"{Fore.RED}[!] Error checking root MFA: {str(e)}{Style.RESET_ALL}")
            return False
    
    def check_users_mfa(self):
        """Check for users without MFA, especially privileged ones"""
        print(f"\n{Fore.CYAN}[*] Checking User MFA Status...{Style.RESET_ALL}")
        
        users_without_mfa = []
        privileged_without_mfa = []
        
        try:
            paginator = self.iam_client.get_paginator('list_users')
            for response in paginator.paginate():
                for user in response['Users']:
                    username = user['UserName']
                    
                    # Check MFA devices
                    mfa_devices = self.iam_client.list_mfa_devices(UserName=username)
                    has_mfa = len(mfa_devices['MFADevices']) > 0
                    
                    if not has_mfa:
                        # Check if user has console access
                        try:
                            login_profile = self.iam_client.get_login_profile(UserName=username)
                            users_without_mfa.append(username)
                            
                            # Check if privileged
                            if self.is_privileged_user(username):
                                privileged_without_mfa.append(username)
                                self.add_finding(
                                    'HIGH',
                                    'Missing MFA on Privileged User',
                                    f'Privileged user {username} has console access without MFA',
                                    f'Enable MFA for user {username}',
                                    username
                                )
                        except self.iam_client.exceptions.NoSuchEntityException:
                            pass  # No console access
            
            if users_without_mfa:
                print(f"{Fore.YELLOW}[!] Found {len(users_without_mfa)} users without MFA{Style.RESET_ALL}")
                print(f"{Fore.RED}[!] {len(privileged_without_mfa)} privileged users without MFA{Style.RESET_ALL}")
            else:
                print(f"{Fore.GREEN}[✓] All users with console access have MFA{Style.RESET_ALL}")
                
        except Exception as e:
            print(f"{Fore.RED}[!] Error checking user MFA: {str(e)}{Style.RESET_ALL}")
    
    def is_privileged_user(self, username):
        """Check if user has admin/privileged permissions"""
        try:
            # Check attached policies
            attached_policies = self.iam_client.list_attached_user_policies(UserName=username)
            for policy in attached_policies['AttachedPolicies']:
                if 'Admin' in policy['PolicyName'] or policy['PolicyArn'].endswith('AdministratorAccess'):
                    return True
            
            # Check group memberships
            groups = self.iam_client.list_groups_for_user(UserName=username)
            for group in groups['Groups']:
                group_policies = self.iam_client.list_attached_group_policies(GroupName=group['GroupName'])
                for policy in group_policies['AttachedPolicies']:
                    if 'Admin' in policy['PolicyName']:
                        return True
        except:
            pass
        
        return False
    
    def check_access_keys_age(self):
        """Check for old access keys"""
        print(f"\n{Fore.CYAN}[*] Checking Access Key Age...{Style.RESET_ALL}")
        
        max_age = self.config['audit_settings']['max_key_age_days']
        old_keys = []
        
        try:
            paginator = self.iam_client.get_paginator('list_users')
            for response in paginator.paginate():
                for user in response['Users']:
                    username = user['UserName']
                    
                    access_keys = self.iam_client.list_access_keys(UserName=username)
                    
                    for key in access_keys['AccessKeyMetadata']:
                        key_age = (datetime.now(timezone.utc) - key['CreateDate']).days
                        
                        if key_age > max_age:
                            old_keys.append({
                                'user': username,
                                'key_id': key['AccessKeyId'],
                                'age': key_age,
                                'status': key['Status']
                            })
                            
                            severity = 'HIGH' if key['Status'] == 'Active' else 'MEDIUM'
                            self.add_finding(
                                severity,
                                'Old Access Key',
                                f'Access key {key["AccessKeyId"]} for user {username} is {key_age} days old',
                                f'Rotate access key for user {username}',
                                username
                            )
            
            if old_keys:
                print(f"{Fore.YELLOW}[!] Found {len(old_keys)} access keys older than {max_age} days{Style.RESET_ALL}")
            else:
                print(f"{Fore.GREEN}[✓] All access keys are within rotation period{Style.RESET_ALL}")
                
        except Exception as e:
            print(f"{Fore.RED}[!] Error checking access keys: {str(e)}{Style.RESET_ALL}")
    
    def check_unused_credentials(self):
        """Check for unused IAM users and credentials"""
        print(f"\n{Fore.CYAN}[*] Checking for Unused Credentials...{Style.RESET_ALL}")
        
        max_unused = self.config['audit_settings']['max_unused_days']
        unused_users = []
        
        try:
            credential_report = self.generate_credential_report()
            
            for user in credential_report:
                if user['user'] == '<root_account>':
                    continue
                
                # Check password last used
                if user.get('password_enabled') == 'true':
                    last_used = user.get('password_last_used')
                    if last_used and last_used != 'N/A' and last_used != 'no_information':
                        last_used_date = datetime.strptime(last_used, '%Y-%m-%dT%H:%M:%S+00:00')
                        days_since = (datetime.now() - last_used_date).days
                        
                        if days_since > max_unused:
                            unused_users.append(user['user'])
                            self.add_finding(
                                'MEDIUM',
                                'Unused Credentials',
                                f'User {user["user"]} has not used password in {days_since} days',
                                f'Consider deactivating or removing user {user["user"]}',
                                user['user']
                            )
                
                # Check access keys
                for key_num in ['1', '2']:
                    if user.get(f'access_key_{key_num}_active') == 'true':
                        last_used = user.get(f'access_key_{key_num}_last_used_date')
                        if last_used and last_used != 'N/A':
                            last_used_date = datetime.strptime(last_used, '%Y-%m-%dT%H:%M:%S+00:00')
                            days_since = (datetime.now() - last_used_date).days
                            
                            if days_since > max_unused:
                                self.add_finding(
                                    'MEDIUM',
                                    'Unused Access Key',
                                    f'Access key {key_num} for {user["user"]} unused for {days_since} days',
                                    f'Deactivate unused access key for {user["user"]}',
                                    user['user']
                                )
            
            if unused_users:
                print(f"{Fore.YELLOW}[!] Found {len(set(unused_users))} users with unused credentials{Style.RESET_ALL}")
            else:
                print(f"{Fore.GREEN}[✓] No long-unused credentials detected{Style.RESET_ALL}")
                
        except Exception as e:
            print(f"{Fore.RED}[!] Error checking unused credentials: {str(e)}{Style.RESET_ALL}")
    
    def generate_credential_report(self):
        """Generate and parse IAM credential report"""
        import csv
        from io import StringIO
        
        # Generate report
        self.iam_client.generate_credential_report()
        
        # Wait for report to be ready
        import time
        while True:
            response = self.iam_client.get_credential_report()
            if response['Content']:
                break
            time.sleep(2)
        
        # Parse CSV report
        report_content = response['Content'].decode('utf-8')
        csv_reader = csv.DictReader(StringIO(report_content))
        
        return list(csv_reader)
    
    def check_overly_permissive_policies(self):
        """Check for policies with wildcards and dangerous permissions"""
        print(f"\n{Fore.CYAN}[*] Checking for Overly Permissive Policies...{Style.RESET_ALL}")
        
        dangerous_perms = self.config['dangerous_permissions']
        risky_policies = []
        
        try:
            # Check customer managed policies
            paginator = self.iam_client.get_paginator('list_policies')
            for response in paginator.paginate(Scope='Local'):
                for policy in response['Policies']:
                    policy_arn = policy['Arn']
                    policy_name = policy['PolicyName']
                    
                    # Get policy document
                    policy_version = self.iam_client.get_policy_version(
                        PolicyArn=policy_arn,
                        VersionId=policy['DefaultVersionId']
                    )
                    
                    policy_doc = policy_version['PolicyVersion']['Document']
                    
                    # Check for dangerous permissions
                    if self.has_dangerous_permissions(policy_doc, dangerous_perms):
                        risky_policies.append(policy_name)
                        self.add_finding(
                            'HIGH',
                            'Overly Permissive Policy',
                            f'Policy {policy_name} contains wildcard or dangerous permissions',
                            f'Review and restrict policy {policy_name} following least privilege',
                            policy_name
                        )
            
            # Check inline policies
            self.check_inline_policies()
            
            if risky_policies:
                print(f"{Fore.RED}[!] Found {len(risky_policies)} overly permissive policies{Style.RESET_ALL}")
            else:
                print(f"{Fore.GREEN}[✓] No obviously permissive policies detected{Style.RESET_ALL}")
                
        except Exception as e:
            print(f"{Fore.RED}[!] Error checking policies: {str(e)}{Style.RESET_ALL}")
    
    def has_dangerous_permissions(self, policy_doc, dangerous_perms):
        """Check if policy contains dangerous permissions"""
        statements = policy_doc.get('Statement', [])
        if not isinstance(statements, list):
            statements = [statements]
        
        for statement in statements:
            if statement.get('Effect') != 'Allow':
                continue
            
            actions = statement.get('Action', [])
            if isinstance(actions, str):
                actions = [actions]
            
            resources = statement.get('Resource', [])
            if isinstance(resources, str):
                resources = [resources]
            
            # Check for wildcards
            if '*' in actions or '*:*' in actions:
                if '*' in resources:
                    return True
            
            # Check for specific dangerous permissions
            for action in actions:
                if action in dangerous_perms:
                    return True
        
        return False
    
    def check_inline_policies(self):
        """Check for inline policies (harder to audit)"""
        print(f"\n{Fore.CYAN}[*] Checking for Inline Policies...{Style.RESET_ALL}")
        
        inline_count = 0
        
        try:
            # Check user inline policies
            paginator = self.iam_client.get_paginator('list_users')
            for response in paginator.paginate():
                for user in response['Users']:
                    username = user['UserName']
                    inline_policies = self.iam_client.list_user_policies(UserName=username)
                    
                    if inline_policies['PolicyNames']:
                        inline_count += len(inline_policies['PolicyNames'])
                        self.add_finding(
                            'MEDIUM',
                            'Inline Policy Usage',
                            f'User {username} has {len(inline_policies["PolicyNames"])} inline policies',
                            f'Convert inline policies to managed policies for {username}',
                            username
                        )
            
            # Check role inline policies
            role_paginator = self.iam_client.get_paginator('list_roles')
            for response in role_paginator.paginate():
                for role in response['Roles']:
                    rolename = role['RoleName']
                    inline_policies = self.iam_client.list_role_policies(RoleName=rolename)
                    
                    if inline_policies['PolicyNames']:
                        inline_count += len(inline_policies['PolicyNames'])
            
            if inline_count > 0:
                print(f"{Fore.YELLOW}[!] Found {inline_count} inline policies{Style.RESET_ALL}")
            else:
                print(f"{Fore.GREEN}[✓] No inline policies detected{Style.RESET_ALL}")
                
        except Exception as e:
            print(f"{Fore.RED}[!] Error checking inline policies: {str(e)}{Style.RESET_ALL}")
    
    def check_role_trust_policies(self):
        """Check for overly permissive role trust policies"""
        print(f"\n{Fore.CYAN}[*] Checking Role Trust Policies...{Style.RESET_ALL}")
        
        risky_roles = []
        
        try:
            paginator = self.iam_client.get_paginator('list_roles')
            for response in paginator.paginate():
                for role in response['Roles']:
                    rolename = role['RoleName']
                    trust_policy = role['AssumeRolePolicyDocument']
                    
                    # Check for wildcard principals
                    statements = trust_policy.get('Statement', [])
                    for statement in statements:
                        principal = statement.get('Principal', {})
                        
                        # Check for wildcard AWS principal
                        if isinstance(principal, dict):
                            aws_principal = principal.get('AWS', '')
                            if aws_principal == '*' or '*' in str(aws_principal):
                                risky_roles.append(rolename)
                                self.add_finding(
                                    'CRITICAL',
                                    'Overly Permissive Role Trust',
                                    f'Role {rolename} trusts wildcard principal (*)',
                                    f'Restrict trust policy for role {rolename} to specific principals',
                                    rolename
                                )
            
            if risky_roles:
                print(f"{Fore.RED}[!] Found {len(risky_roles)} roles with risky trust policies{Style.RESET_ALL}")
            else:
                print(f"{Fore.GREEN}[✓] Role trust policies appear properly restricted{Style.RESET_ALL}")
                
        except Exception as e:
            print(f"{Fore.RED}[!] Error checking role trust policies: {str(e)}{Style.RESET_ALL}")
    
    def add_finding(self, severity, category, description, remediation, resource):
        """Add a security finding"""
        self.findings[severity].append({
            'category': category,
            'description': description,
            'remediation': remediation,
            'resource': resource,
            'timestamp': datetime.now().isoformat()
        })
        self.stats[severity] += 1
    
    def generate_report(self):
        """Generate comprehensive audit report"""
        print(f"\n{Fore.CYAN}{'='*80}{Style.RESET_ALL}")
        print(f"{Fore.CYAN}IAM SECURITY AUDIT REPORT{Style.RESET_ALL}")
        print(f"{Fore.CYAN}{'='*80}{Style.RESET_ALL}")
        
        account_id = self.get_account_id()
        print(f"\nAccount ID: {account_id}")
        print(f"Scan Time: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        
        # Summary statistics
        print(f"\n{Fore.YELLOW}FINDINGS SUMMARY:{Style.RESET_ALL}")
        print(f"  {Fore.RED}CRITICAL: {self.stats['CRITICAL']}{Style.RESET_ALL}")
        print(f"  {Fore.YELLOW}HIGH: {self.stats['HIGH']}{Style.RESET_ALL}")
        print(f"  {Fore.BLUE}MEDIUM: {self.stats['MEDIUM']}{Style.RESET_ALL}")
        print(f"  LOW: {self.stats['LOW']}")
        
        # Detailed findings
        for severity in ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW']:
            if self.findings[severity]:
                color = Fore.RED if severity == 'CRITICAL' else Fore.YELLOW if severity == 'HIGH' else Fore.BLUE
                print(f"\n{color}{severity} FINDINGS:{Style.RESET_ALL}")
                
                table_data = []
                for finding in self.findings[severity]:
                    table_data.append([
                        finding['category'],
                        finding['description'][:60] + '...' if len(finding['description']) > 60 else finding['description'],
                        finding['resource']
                    ])
                
                print(tabulate(table_data, headers=['Category', 'Description', 'Resource'], tablefmt='grid'))
        
        # Save to file
        report_file = f"reports/iam_audit_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
        with open(report_file, 'w') as f:
            json.dump({
                'account_id': account_id,
                'scan_time': datetime.now().isoformat(),
                'statistics': self.stats,
                'findings': dict(self.findings)
            }, f, indent=2, default=str)
        
        print(f"\n{Fore.GREEN}Full report saved to: {report_file}{Style.RESET_ALL}")
        
        return self.stats['CRITICAL'] + self.stats['HIGH']
    
    def run_audit(self):
        """Run complete IAM security audit"""
        print(f"{Fore.CYAN}Starting AWS IAM Security Audit...{Style.RESET_ALL}")
        print(f"{Fore.CYAN}Account: {self.get_account_id()}{Style.RESET_ALL}\n")
        
        # Run all checks
        self.check_root_mfa()
        self.check_users_mfa()
        self.check_access_keys_age()
        self.check_unused_credentials()
        self.check_overly_permissive_policies()
        self.check_role_trust_policies()
        
        # Generate report
        critical_high_count = self.generate_report()
        
        print(f"\n{Fore.CYAN}{'='*80}{Style.RESET_ALL}")
        
        return critical_high_count


def main():
    """Main execution function"""
    try:
        auditor = IAMAuditor()
        critical_high = auditor.run_audit()
        
        # Exit with error code if critical/high findings
        if critical_high > 0:
            print(f"\n{Fore.RED}[!] Audit completed with {critical_high} CRITICAL/HIGH findings{Style.RESET_ALL}")
            sys.exit(1)
        else:
            print(f"\n{Fore.GREEN}[✓] Audit completed successfully - no critical issues found{Style.RESET_ALL}")
            sys.exit(0)
            
    except Exception as e:
        print(f"\n{Fore.RED}[!] Audit failed: {str(e)}{Style.RESET_ALL}")
        import traceback
        traceback.print_exc()
        sys.exit(2)


if __name__ == '__main__':
    main()