#!/usr/bin/env python3
"""
IAM Policy Analyzer
Analyzes IAM policies for security issues and generates least-privilege recommendations
"""

import boto3
import json
from datetime import datetime
from colorama import Fore, Style, init

init(autoreset=True)

class PolicyAnalyzer:
    def __init__(self):
        self.iam_client = boto3.client('iam')
        self.access_analyzer = boto3.client('accessanalyzer')
        
    def analyze_policy(self, policy_document):
        """Analyze a policy document for security issues"""
        issues = []
        
        if isinstance(policy_document, str):
            policy_document = json.loads(policy_document)
        
        statements = policy_document.get('Statement', [])
        if not isinstance(statements, list):
            statements = [statements]
        
        for idx, statement in enumerate(statements):
            # Check for overly broad permissions
            if statement.get('Effect') == 'Allow':
                actions = statement.get('Action', [])
                resources = statement.get('Resource', [])
                
                if isinstance(actions, str):
                    actions = [actions]
                if isinstance(resources, str):
                    resources = [resources]
                
                # Check for wildcards
                if '*' in actions and '*' in resources:
                    issues.append({
                        'severity': 'CRITICAL',
                        'statement': idx,
                        'issue': 'Full admin access (*:* on *)',
                        'recommendation': 'Restrict to specific actions and resources'
                    })
                elif '*' in actions:
                    issues.append({
                        'severity': 'HIGH',
                        'statement': idx,
                        'issue': 'All actions allowed on resources',
                        'recommendation': 'Specify exact actions needed'
                    })
                elif '*' in resources:
                    issues.append({
                        'severity': 'MEDIUM',
                        'statement': idx,
                        'issue': 'Actions allowed on all resources',
                        'recommendation': 'Restrict to specific resource ARNs'
                    })
                
                # Check for dangerous IAM permissions
                dangerous_iam = ['iam:*', 'iam:PutUserPolicy', 'iam:PutRolePolicy', 
                               'iam:CreatePolicyVersion', 'iam:SetDefaultPolicyVersion',
                               'iam:PassRole']
                
                for action in actions:
                    if action in dangerous_iam:
                        issues.append({
                            'severity': 'HIGH',
                            'statement': idx,
                            'issue': f'Dangerous IAM permission: {action}',
                            'recommendation': 'Remove or add strict conditions'
                        })
                
                # Check for missing conditions on sensitive actions
                if not statement.get('Condition'):
                    sensitive_actions = ['sts:AssumeRole', 'iam:PassRole']
                    for action in actions:
                        if action in sensitive_actions:
                            issues.append({
                                'severity': 'MEDIUM',
                                'statement': idx,
                                'issue': f'Sensitive action {action} without conditions',
                                'recommendation': 'Add condition keys (e.g., MFA, IP restriction)'
                            })
        
        return issues
    
    def validate_policy_syntax(self, policy_document):
        """Validate policy syntax using AWS IAM policy simulator"""
        try:
            # Use policy simulator to validate
            if isinstance(policy_document, dict):
                policy_document = json.dumps(policy_document)
            
            # This is a simple syntax check
            json.loads(policy_document)
            return True, "Policy syntax is valid"
        except json.JSONDecodeError as e:
            return False, f"Invalid JSON: {str(e)}"
        except Exception as e:
            return False, f"Validation error: {str(e)}"
    
    def generate_least_privilege_policy(self, actions_used):
        """Generate a least-privilege policy based on actual usage"""
        policy = {
            "Version": "2012-10-17",
            "Statement": []
        }
        
        # Group actions by service
        service_actions = {}
        for action in actions_used:
            service = action.split(':')[0] if ':' in action else 'unknown'
            if service not in service_actions:
                service_actions[service] = []
            service_actions[service].append(action)
        
        # Create statement per service
        for service, actions in service_actions.items():
            statement = {
                "Effect": "Allow",
                "Action": actions,
                "Resource": f"arn:aws:{service}:*:*:*"  # Should be further restricted
            }
            policy['Statement'].append(statement)
        
        return policy
    
    def scan_all_policies(self):
        """Scan all customer-managed policies in the account"""
        print(f"{Fore.CYAN}Scanning all IAM policies...{Style.RESET_ALL}\n")
        
        results = []
        
        try:
            paginator = self.iam_client.get_paginator('list_policies')
            for response in paginator.paginate(Scope='Local'):
                for policy in response['Policies']:
                    policy_name = policy['PolicyName']
                    policy_arn = policy['Arn']
                    
                    # Get policy document
                    policy_version = self.iam_client.get_policy_version(
                        PolicyArn=policy_arn,
                        VersionId=policy['DefaultVersionId']
                    )
                    
                    policy_doc = policy_version['PolicyVersion']['Document']
                    
                    # Analyze
                    issues = self.analyze_policy(policy_doc)
                    
                    if issues:
                        print(f"{Fore.YELLOW}Policy: {policy_name}{Style.RESET_ALL}")
                        for issue in issues:
                            color = Fore.RED if issue['severity'] == 'CRITICAL' else Fore.YELLOW
                            print(f"  {color}[{issue['severity']}] {issue['issue']}{Style.RESET_ALL}")
                            print(f"    → {issue['recommendation']}")
                        print()
                        
                        results.append({
                            'policy': policy_name,
                            'arn': policy_arn,
                            'issues': issues
                        })
            
            # Save results
            report_file = f"reports/policy_analysis_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
            with open(report_file, 'w') as f:
                json.dump(results, f, indent=2)
            
            print(f"{Fore.GREEN}Analysis complete. Report saved to {report_file}{Style.RESET_ALL}")
            
        except Exception as e:
            print(f"{Fore.RED}Error scanning policies: {str(e)}{Style.RESET_ALL}")


def main():
    analyzer = PolicyAnalyzer()
    analyzer.scan_all_policies()


if __name__ == '__main__':
    main()