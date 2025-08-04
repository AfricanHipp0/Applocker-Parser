#!/usr/bin/env python3
"""
AppLocker XML Parser
Parses AppLocker XML files and generates structured HTML reports with filtering
"""

import argparse
import xml.etree.ElementTree as ET
import json
import sys
from pathlib import Path
from datetime import datetime
from typing import List, Dict, Any, Optional


class AppLockerRule:
    """Represents a single AppLocker rule"""
    
    def __init__(self, rule_element: ET.Element, rule_type: str):
        self.type = rule_type
        self.subtype = self._get_rule_subtype(rule_element)
        self.name = rule_element.get('Name', 'Unknown')
        self.id = rule_element.get('Id', 'Unknown')
        self.action = rule_element.get('Action', 'Unknown')
        self.sid = rule_element.get('UserOrGroupSid', 'Unknown')
        self.description = rule_element.get('Description', 'No description provided')
        
        # Store the raw XML for this rule
        self.raw_xml = ET.tostring(rule_element, encoding='unicode', method='xml')
        
        # Extract rule-specific conditions
        self.path = 'N/A'
        self.publisher = 'N/A'
        self.product = 'N/A'
        self.binary = 'N/A'
        self.hash_version = 'N/A'
        
        self._extract_conditions(rule_element)
        
        # Determine risk level based on SID and action
        if self.sid == 'S-1-1-0' and self.action == 'Allow':
            self.risk = 'INVESTIGATE'
        elif self.sid != 'S-1-1-0' and self.action == 'Allow':
            self.risk = 'NEUTRAL'
        else:
            self.risk = 'SAFE'
    
    def _get_rule_subtype(self, rule_element: ET.Element) -> str:
        """Determine the rule subtype based on the XML tag"""
        tag = rule_element.tag
        if 'FilePathRule' in tag:
            return 'Path'
        elif 'FilePublisherRule' in tag:
            return 'Publisher'
        elif 'FileHashRule' in tag:
            return 'Hash'
        return 'Unknown'
    
    def _extract_conditions(self, rule_element: ET.Element):
        """Extract rule-specific conditions based on rule type"""
        if self.subtype == 'Path':
            path_condition = rule_element.find('.//FilePathCondition')
            if path_condition is not None:
                self.path = path_condition.get('Path', 'Unknown')
        
        elif self.subtype == 'Publisher':
            pub_condition = rule_element.find('.//FilePublisherCondition')
            if pub_condition is not None:
                self.publisher = pub_condition.get('PublisherName', 'Unknown')
                self.product = pub_condition.get('ProductName', 'Unknown')
                self.binary = pub_condition.get('BinaryName', 'Unknown')
                
                version_range = pub_condition.find('.//BinaryVersionRange')
                if version_range is not None:
                    self.hash_version = version_range.get('LowSection', 'Unknown')
        
        elif self.subtype == 'Hash':
            hash_element = rule_element.find('.//FileHash')
            if hash_element is not None:
                self.hash_version = hash_element.get('Data', 'Unknown')
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert rule to dictionary for JSON serialization"""
        return {
            'type': self.type,
            'subtype': self.subtype,
            'name': self.name,
            'id': self.id,
            'action': self.action,
            'sid': self.sid,
            'path': self.path,
            'publisher': self.publisher,
            'product': self.product,
            'binary': self.binary,
            'hash': self.hash_version,
            'risk': self.risk,
            'description': self.description,
            'raw_xml': self.raw_xml
        }


class AppLockerParser:
    """Main parser class for AppLocker XML files"""
    
    def __init__(self, xml_file: Path):
        self.xml_file = xml_file
        self.rules: List[AppLockerRule] = []
        self.enforcement_modes: Dict[str, str] = {}
    
    def parse(self) -> None:
        """Parse the AppLocker XML file"""
        try:
            tree = ET.parse(self.xml_file)
            root = tree.getroot()
            
            # Extract enforcement modes
            self._extract_enforcement_modes(root)
            
            # Extract rules from all rule collections
            for rule_type in ['Exe', 'Msi', 'Script', 'Dll']:
                self._extract_rules_by_type(root, rule_type)
            
            print(f"Successfully parsed {len(self.rules)} rules")
            
        except ET.ParseError as e:
            print(f"Error parsing XML file: {e}")
            sys.exit(1)
        except FileNotFoundError:
            print(f"Error: File '{self.xml_file}' not found")
            sys.exit(1)
        except Exception as e:
            print(f"Unexpected error: {e}")
            sys.exit(1)
    
    def _extract_enforcement_modes(self, root: ET.Element) -> None:
        """Extract enforcement modes for each rule collection type"""
        for rule_type in ['Exe', 'Msi', 'Script', 'Dll']:
            collection = root.find(f".//RuleCollection[@Type='{rule_type}']")
            if collection is not None:
                self.enforcement_modes[rule_type] = collection.get('EnforcementMode', 'Not Configured')
            else:
                self.enforcement_modes[rule_type] = 'Not Configured'
    
    def _extract_rules_by_type(self, root: ET.Element, rule_type: str) -> None:
        """Extract all rules of a specific type"""
        collection = root.find(f".//RuleCollection[@Type='{rule_type}']")
        if collection is None:
            print(f"No {rule_type} rules found")
            return
        
        rule_count = 0
        for rule_tag in ['FilePathRule', 'FilePublisherRule', 'FileHashRule']:
            rules = collection.findall(f".//{rule_tag}")
            for rule_element in rules:
                try:
                    rule = AppLockerRule(rule_element, rule_type)
                    self.rules.append(rule)
                    rule_count += 1
                except Exception as e:
                    print(f"Warning: Failed to parse {rule_tag} in {rule_type}: {e}")
        
        print(f"Found {rule_count} {rule_type} rules")


class HTMLReportGenerator:
    """Generates HTML reports from parsed AppLocker rules"""
    
    def __init__(self, template_file: Optional[Path] = None):
        """Initialize with optional external template file"""
        self.template_file = template_file or Path("applocker_template.html")
    
    def generate(self, rules: List[AppLockerRule], enforcement_modes: Dict[str, str], 
                 title: str, output_file: Path) -> None:
        """Generate HTML report from parsed rules"""
        
        # Load template
        template_content = self._load_template()
        
        # Calculate statistics
        total_rules = len(rules)
        allow_rules = len([r for r in rules if r.action == 'Allow'])
        deny_rules = len([r for r in rules if r.action == 'Deny'])
        
        # Convert rules to JSON
        rules_json = json.dumps([rule.to_dict() for rule in rules])
        
    def generate(self, rules: List[AppLockerRule], enforcement_modes: Dict[str, str], 
                 title: str, output_file: Path) -> None:
        """Generate HTML report from parsed rules"""
        
        # Calculate statistics
        total_rules = len(rules)
        allow_rules = len([r for r in rules if r.action == 'Allow'])
        deny_rules = len([r for r in rules if r.action == 'Deny'])
        
        # Convert rules to JSON (escape for JavaScript)
        rules_json = json.dumps([rule.to_dict() for rule in rules])
        
        # Try to load external template first
        if self.template_file and self.template_file.exists():
            print(f"Using external template: {self.template_file}")
            try:
                with open(self.template_file, 'r', encoding='utf-8') as f:
                    template_content = f.read()
                
                # Direct string replacement with actual values
                html_content = template_content
                html_content = html_content.replace('{{ title }}', title)
                html_content = html_content.replace('{{ timestamp }}', datetime.now().strftime('%Y-%m-%d %H:%M:%S'))
                html_content = html_content.replace('{{ total_rules }}', str(total_rules))
                html_content = html_content.replace('{{ allow_rules }}', str(allow_rules))
                html_content = html_content.replace('{{ deny_rules }}', str(deny_rules))
                html_content = html_content.replace('{{ rules_json }}', rules_json)
                
                # Replace enforcement modes
                html_content = html_content.replace('{{ enforcement.Exe }}', enforcement_modes.get('Exe', 'Not Configured'))
                html_content = html_content.replace('{{ enforcement.Msi }}', enforcement_modes.get('Msi', 'Not Configured'))
                html_content = html_content.replace('{{ enforcement.Script }}', enforcement_modes.get('Script', 'Not Configured'))
                html_content = html_content.replace('{{ enforcement.Dll }}', enforcement_modes.get('Dll', 'Not Configured'))
                
            except Exception as e:
                print(f"Error reading template: {e}")
                html_content = self._generate_simple_html(title, total_rules, allow_rules, deny_rules, rules_json)
        else:
            print("No external template found, using built-in template")
            html_content = self._generate_simple_html(title, total_rules, allow_rules, deny_rules, rules_json)
        
        # Write to file
        try:
            with open(output_file, 'w', encoding='utf-8') as f:
                f.write(html_content)
            
            print(f"HTML report generated successfully: {output_file}")
            print(f"Report contains {total_rules} rules ({allow_rules} Allow, {deny_rules} Deny)")
            
        except Exception as e:
            print(f"Error writing HTML file: {e}")
            sys.exit(1)

def main():
    """Main entry point"""
    parser = argparse.ArgumentParser(
        description='Parse AppLocker XML files and generate HTML reports',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog='''
Examples:
  %(prog)s applocker.xml
  %(prog)s -o report.html -t "Company Policy" applocker.xml
  %(prog)s --template custom_template.html applocker.xml
        '''
    )
    
    parser.add_argument('input_file', type=Path, help='AppLocker XML file to parse')
    parser.add_argument('-o', '--output', type=Path, default='applocker_report.html',
                       help='Output HTML file (default: applocker_report.html)')
    parser.add_argument('-t', '--title', default='AppLocker Policy Report',
                       help='Report title (default: AppLocker Policy Report)')
    parser.add_argument('--template', type=Path, 
                       help='Custom HTML template file (default: applocker_template.html)')
    parser.add_argument('--version', action='version', version='AppLocker Parser 2.0')
    
    args = parser.parse_args()
    
    # Validate input file
    if not args.input_file.exists():
        print(f"Error: Input file '{args.input_file}' not found")
        sys.exit(1)
    
    print(f"Parsing AppLocker XML file: {args.input_file}")
    print(f"Generating HTML report: {args.output}")
    
    # Parse the XML file
    applocker_parser = AppLockerParser(args.input_file)
    applocker_parser.parse()
    
    # Generate HTML report
    template_file = args.template or Path("applocker_template.html")
    report_generator = HTMLReportGenerator(template_file)
    report_generator.generate(
        rules=applocker_parser.rules,
        enforcement_modes=applocker_parser.enforcement_modes,
        title=args.title,
        output_file=args.output
    )
    print(f"\nOpen {args.output} in a web browser to view the report.")


if __name__ == '__main__':
    main()