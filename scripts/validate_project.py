import os


PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


REQUIRED_FOLDERS = [
    "docs",
    "queries",
    "reports",
    "screenshots",
    "scripts"
]


REQUIRED_FILES = [
    "README.md",

    "docs/alert_rules.md",
    "docs/investigation_playbook.md",
    "docs/soc_dashboard.md",
    "docs/mitre_attack_mapping.md",

    "queries/powershell_detection.md",
    "queries/process_creation_detection.md",
    "queries/network_connection_detection.md",
    "queries/file_creation_detection.md",
    "queries/registry_modification_detection.md",

    "reports/powershell_investigation.md",
    "reports/detection_testing_report.md"
]


def check_folders():
    print("\nChecking project folders...\n")

    status = True

    for folder in REQUIRED_FOLDERS:
        path = os.path.join(PROJECT_ROOT, folder)

        if os.path.exists(path):
            print(f"[OK] Folder found: {folder}")
        else:
            print(f"[MISSING] Folder: {folder}")
            status = False

    return status


def check_files():
    print("\nChecking project files...\n")

    status = True

    for file in REQUIRED_FILES:
        path = os.path.join(PROJECT_ROOT, file)

        if os.path.exists(path):
            print(f"[OK] File found: {file}")
        else:
            print(f"[MISSING] File: {file}")
            status = False

    return status


def main():

    print("=" * 50)
    print("Splunk Security Validator")
    print("Project Validation Tool")
    print("=" * 50)

    folders_ok = check_folders()
    files_ok = check_files()

    print("\nValidation Result")
    print("-" * 50)

    if folders_ok and files_ok:
        print("SUCCESS: Project structure is valid")
    else:
        print("WARNING: Some project components are missing")


if __name__ == "__main__":
    main()