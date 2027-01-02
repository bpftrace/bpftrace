#!/usr/bin/env python3
"""
Python script to generate documentation in stdlib.md
"""

import glob
import os
import sys
import re
from typing import Optional

class MissingSummaryError(Exception):
    pass

class MissingVariantError(Exception):
    pass


class Helper:
    name: str = ""
    summary: str = ""
    variants: list[str] = []
    deprecated_variants: list[str] = []
    description: str = ""

    def __init__(self):
        self.variants = []
        self.deprecated_variants = []

def parse_variant_string(line: str) -> Optional[str]:
    pattern = r':variant\s+(.+)'

    match = re.match(pattern, line.strip())
    if match:
        return match.group(1).strip()

    return None

def parse_deprecated_variant_string(line: str) -> Optional[str]:
    pattern = r':deprecated_variant\s+(.+)'

    match = re.match(pattern, line.strip())
    if match:
        return match.group(1).strip()

    return None

def variant_has_no_args(variant: str) -> bool:
    return "()" in variant

def parse_function_name_string(line: str) -> Optional[str]:
    pattern = r':function\s+(.+)'

    match = re.match(pattern, line.strip())
    if match:
        return match.group(1).strip()

    return None

def parse_macro_name(line: str) -> Optional[str]:
    # Pattern to match "macro name("
    pattern = r'macro\s+([^(]+)\('

    match = re.match(pattern, line.strip())
    if match:
        return match.group(1).strip()

    return None

def add_example_from_test(reference: str) -> str:
    test_suite, separator, test_name = reference.partition(":")
    if not separator or not test_suite or not test_name:
        raise ValueError(f"Invalid example reference: {reference}")

    with open(f"tests/runtime/{test_suite}", encoding="utf-8") as file:
        tests = file.read().split("\n\n")

    matches = [test for test in tests
               if re.search(rf"^NAME[ \t]+{re.escape(test_name)}[ \t]*$", test, re.M)]
    if len(matches) != 1:
        raise ValueError(f"Expected one test named '{reference}', found {len(matches)}")

    fields = {"PROG": [], "EXPECT": []}
    field = ""
    for line in matches[0].splitlines():
        if line.startswith("#"):
            continue

        # Continuation lines are indented by the length of PROG or EXPECT plus one space.
        indent = len(field) + 1
        if field in fields and line[:indent].isspace():
            # Remove the alignment indentation before appending the line.
            fields[field][-1] += "\n" + line[indent:]
            continue

        parts = line.strip().split(maxsplit=1)
        field = parts[0] if parts else ""
        if field in fields:
            fields[field].append(parts[1] if len(parts) > 1 else "")

    if len(fields["PROG"]) != 1 or not fields["PROG"][0]:
        raise ValueError(f"Example '{reference}' must have a PROG directive")

    example = f"```bpftrace\n{fields['PROG'][0]}\n"
    output = "\n".join(fields["EXPECT"]).splitlines()
    if output:
        example += f"// Prints: {output[0]}\n"
        example += "".join(f"// {line}\n" for line in output[1:])
    return example + "```\n"

def read_file_lines(file_path: str) -> Optional[list[Helper]]:
    helpers: list[Helper] = []
    try:
        if not os.path.exists(file_path):
            print(f"Error: File '{file_path}' not found.")
            return None

        current = Helper()
        with open(file_path, 'r', encoding='utf-8') as file:
            for line in file:
                line_content = line.lstrip().rstrip()
                if line_content.startswith("//"):
                    # Don't strip, because we may have markdown with meaningful
                    # whitespace at the beginning of the line that we preserve.
                    line_content = line_content[2:]
                    if len(line_content) > 0 and line_content[:1].isspace():
                        line_content = line_content[1:]
                    if line_content.startswith(":summary "):
                        current.summary = line_content[len(":summary "):].strip()
                    elif line_content.startswith(":variant"):
                        parsed_variant = parse_variant_string(line_content)
                        if parsed_variant:
                            current.variants.append(parsed_variant)
                            if variant_has_no_args(parsed_variant):
                                current.variants.append(parsed_variant.replace("()", ""))
                    elif line_content.startswith(":deprecated_variant"):
                        parsed_variant = parse_deprecated_variant_string(line_content)
                        if parsed_variant:
                            current.deprecated_variants.append(parsed_variant)

                    elif line_content.startswith(":function"):
                        parsed_function_name = parse_function_name_string(line_content)
                        if parsed_function_name:
                            current.name = parsed_function_name
                    elif line_content == ":example" or line_content.startswith(":example "):
                        current.description += add_example_from_test(line_content[len(":example"):].strip())
                    elif current.summary and (
                        line_content or current.description
                    ):
                        current.description += line_content + "\n"
                elif line_content.startswith("macro"):
                    parsed_name = parse_macro_name(line_content)
                    if parsed_name:
                        current.name = parsed_name
                        # A summary marks a documented macro.
                        if current.summary:
                            helpers.append(current)
                        # Fail without a summary, but skip undocumented internal macros.
                        elif current.variants or current.deprecated_variants:
                            raise MissingSummaryError(current.name)
                    current = Helper()
                else:
                    if current.name:
                        helpers.append(current)
                    current = Helper()

        if current.name:
            helpers.append(current)

        for helper in helpers:
            if not helper.summary:
                raise MissingSummaryError(helper.name)
            if not (helper.variants or helper.deprecated_variants):
                raise MissingVariantError(helper.name)

        return helpers

    except PermissionError:
        print(f"Error: Permission denied to read '{file_path}'.")
        return None
    except UnicodeDecodeError:
        print(f"Error: Unable to decode '{file_path}' as UTF-8.")
        return None
    except MissingSummaryError as e:
        print(f"Error: Missing :summary for helper '{e}' in '{file_path}'.")
        return None
    except MissingVariantError as e:
        print(f"Error: Missing :variant or :deprecated_variant for helper '{e}' in '{file_path}'.")
        return None
    except Exception as e:
        print(f"Error reading file '{file_path}': {e}")
        return None

def write_markdown_doc(helpers: list[Helper]):
    print("Writing markdown file to docs/stdlib.md")

    current_lines = []
    with open("docs/stdlib.md", "r", encoding="utf-8") as file:
        current_lines = file.readlines()

    in_helpers_section = False
    cleaned_lines = []
    for raw_line in current_lines:
        line = raw_line.strip()
        if line == "## Helpers":
            in_helpers_section = True
        elif line == "## Map Value Functions":
            in_helpers_section = False
        elif in_helpers_section:
            continue

        cleaned_lines.append(raw_line)

    updated_lines = []
    for cleaned_line in cleaned_lines:
        line = cleaned_line.strip()
        if line == "## Helpers":
            updated_lines.append(cleaned_line)
            updated_lines.append("\n")

            for helper in helpers:
                updated_lines.append(f"### {helper.name}\n")
                updated_lines.append(f"\n{helper.summary}\n\n")
                for variant in helper.variants:
                    updated_lines.append(f"- `{variant}`\n")
                for variant in helper.deprecated_variants:
                    updated_lines.append(f"- deprecated `{variant}`\n")
                updated_lines.append("\n")
                if helper.description:
                    updated_lines.append(f"{helper.description}\n\n")
        else:
            updated_lines.append(cleaned_line)

    with open("docs/stdlib.md", "w", encoding="utf-8") as file:
        file.writelines(updated_lines)

def main():
    stdlib_files = glob.glob("src/stdlib/**/*.bt", recursive=True)

    if len(stdlib_files) == 0:
        print("Didn't find any stdlib files")
        sys.exit(1)
    else:
        print(f"All stdlib files: {stdlib_files}")

    all_helpers: list[Helper] = []
    for file in stdlib_files:
        helpers = read_file_lines(file)
        if helpers is None:
            sys.exit(1)
        all_helpers += helpers

    if len(all_helpers) > 0:
        sorted_by_name = sorted(all_helpers, key=lambda h: h.name)
        write_markdown_doc(sorted_by_name)
    else:
        sys.exit(1)

if __name__ == "__main__":
    main()
