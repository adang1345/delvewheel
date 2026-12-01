## 1.13.4 <sub><sup>(_1 December 2026_)</sup></sub>
- Fix `KeyError` when an existing DLL is imported by another binary in the wheel, and certain command-line flags are used.

## 1.13.3 <sub><sup>(_24 November 2026_)</sup></sub>
- Don't vendor `vcruntime140.dll` for wheels targeting PyPy v8.
- Update GitHub Actions.

## 1.13.2 <sub><sup>(_9 October 2026_)</sup></sub>
- Write wheel metadata files in UTF-8 regardless of locale.
- Add Python 3.15 to trove classifiers.
- Update GitHub Actions.

## 1.13.1 <sub><sup>(_28 August 2026_)</sup></sub>
- Improve GitHub Actions security.
- Ignore invalid `PATH` entries instead of raising `OSError`.
- Fix `ValueError` when a vendored DLL has a timestamp outside what's supported by the ZIP format.
- Fix `FileNotFoundError` on a case-sensitive file system when the wheel extraction directory has a capital letter or when an extension module resides in a package with a capital letter.
- Fix `.py` patch when `__future__` import is split across multiple lines.
- Fix argument validation for `replace-needed` when `-change` specifies the old DLL name more than once but with different case. Previously, the last `-change` argument overrode the previous value. Now, an exception is raised.
- Fix error when repairing a non-x64 wheel with an unrecognized platform tag.
- Allow surrounding whitespace and empty components within the values specified with `--include`, `--exclude`, `--no-mangle`, `--add-path`, and `--namespace-pkg`.
- Fail fast when `--with-mangle` is incorrectly specified without `--ignore-existing`. Previously, the wheel was extracted before an exception was raised. Now, the exception is raised at the beginning during argument validation.
- Speed up test suite by disabling ZIP compression when testing and by extracting a wheel directly instead of using `pip`. This halves the runtime for each GitHub Actions CI run.
- When repairing multiple wheels with a single command, prevent the internal state from repairing one wheel from polluting the state for repairing subsequent wheels. Previously, DLLs excluded based on the targeted Python version for the first wheel were also excluded when repairing subsequent wheels, regardless of the targeted Python versions for the subsequent wheels.
- Improve performance by reducing redundant calls when searching for DLL dependencies or parsing DLL files.
- Reduce memory usage by reading files in chunks.

## 1.13.0 <sub><sup>(_28 May 2026_)</sup></sub>
- Ignore `PermissionError` when searching `PATH` for DLLs if the user has insufficient permissions to view a path entry.
- Introduce `replace-needed` subcommand.

## 1.12.1 <sub><sup>(_6 May 2026_)</sup></sub>
- Support the `abi3t` tag defined in [PEP 803](https://peps.python.org/pep-0803/).
- Improve the Limitations section of the README.
- Improve support for `abi3` wheels targeting the very old Python 3.3 and 3.4.
- Add `combase.dll` to DLL exclusion list.
- Update GitHub Actions.
- Exclude DLLs needed for GraalPy runtime when repairing GraalPy wheels.

## 1.12.0 <sub><sup>(_20 January 2026_)</sup></sub>
- Warn if requested verbosity level exceeds the maximum supported level.
- Warn if wheel signature is removed.
- Remove DLLs with no exports from the list of Windows system DLLs.
- Make `delvewheel` lowercase in output.
- Support `*` wildcard with `--no-mangle` and `--exclude`.
- Update GitHub Actions.

## 1.11.2 <sub><sup>(_3 October 2025_)</sup></sub>
- Update GitHub Actions dependencies.
- Add note to README about licensing implications for vendored DLLs.
- Add Python 3.14 trove classifier.
- Improve the MSVC++ redistributable version compatibility check.
- Modernize the `pyproject.toml` specifications for building the project.
- Improve file hashing performance when `delvewheel` is run using Python 3.11+. This speeds up DLL name-mangling and writing the `RECORD` metadata file.
- Create `requirements.txt` and `requirements-dev.txt` to facilitate the development process.

## 1.11.1 <sub><sup>(_5 August 2025_)</sup></sub>
- Miscellaneous README improvements.
- Fix `UnicodeDecodeError` when patching `.py` files containing Unicode characters.
- Don't strip off ending newline when inserting `.py` patch after docstring.

## 1.11.0 <sub><sup>(_18 July 2025_)</sup></sub>
- Introduce the `--analyze-existing-exes` option.
- Revise the hashing algorithm for name mangling to permit limited DLL sharing between wheels. DLLs should be safe to share between projects if they are bitwise identical prior to name-mangling and all their direct dependencies that will be name-mangled are also bitwise identical. Change the hashing algorithm to derive the hash from the DLL contents and the hashes of all its direct dependencies which will be name-mangled. This reduces memory usage by allowing only one copy of a DLL to be loaded into a `python.exe` process when it is safe to do so.

## 1.10.1 <sub><sup>(_24 April 2025_)</sup></sub>
- Update GitHub Actions CI pipeline dependencies.
- Improve documentation.
- Fix a log message that incorrectly labeled existing DLLs as extension modules when `--analyze-existing -v` was used.
- Bump the minimum supported Python version to 3.9 for running `delvewheel` itself. Wheels with a target Python version under 3.9 can still be repaired.
- Clip `SOURCE_DATE_EPOCH` when it is out of the ZIP timestamp range instead of raising an exception.

## 1.10.0 <sub><sup>(_15 January 2025_)</sup></sub>
- Introduce the `--with-mangle` option.

## 1.9.1 <sub><sup>(_9 January 2025_)</sup></sub>
- Use https://github.com/pypa/gh-action-pypi-publish to deploy to PyPI.
- If the wheel is signed, then unsign it when repairing instead of leaving it with an invalid signature.
- Place `.dist-info` at the end of the archive as recommended by PEP 427.
- Support the `*` wildcard in the wheel filename.

## 1.9.0 <sub><sup>(_12 November 2024_)</sup></sub>
- Introduce the `--custom-patch` option.

## 1.8.3 <sub><sup>(_24 October 2024_)</sup></sub>
- Detect the correct ABI tag (`cp313td`) for the debug free-threaded build of Python.
- Bump the minimum supported Python version to 3.8 for running `delvewheel` itself. Wheels with a target Python version under 3.8 can still be repaired.
- Improve documentation for the `-L` option.

## 1.8.2 <sub><sup>(_19 September 2024_)</sup></sub>
- Define the types for all `ctypes` function calls. This ensures that no information is lost from implicit downcasts.
- Fix overzealous warnings if the vendored Microsoft Visual C++ runtime is too old. Now, the warning is issued only if the vendored Microsoft Visual C++ runtime comes from an older platform toolset than that which the application was built against.

## 1.8.1 <sub><sup>(_27 August 2024_)</sup></sub>
- To improve performance during name mangling, fix the PE checksum only if the checksum existed previously.
- Require `pefile` >= 2024.8.26 and make the changes necessary to work with this version of `pefile`.

## 1.8.0 <sub><sup>(_16 August 2024_)</sup></sub>
- Improve performance when the `.load-order` file is used for Python <= 3.7 or Conda Python <= 3.9.
- Warn if the vendored Microsoft Visual C++ runtime DLLs are too old. These DLLs do not provide forward compatibility, and compatibility issues may result if the vendored Microsoft Visual C++ runtime DLLs are older than those that the application was built against.
- Rename `--add-dll` to `--include`. `--add-dll` will continue to be supported as an alias.
- Rename `--no-dll` to `--exclude`. `--no-dll` will continue to be supported as an alias.
- Allow `--add-path`, `--include`, `--exclude`, and `--no-mangle` to be specified multiple times. When specified multiple times, values are combined.

## 1.7.4 <sub><sup>(_7 August 2024_)</sup></sub>
- Fix `OSError: Error loading *.dll; The operation completed successfully.` Previously, this error occurred intermittently when importing packages for Python <= 3.7 or Conda Python <= 3.9.

## 1.7.3 <sub><sup>(_6 August 2024_)</sup></sub>
- Don't vendor the free-threaded Python DLL, e.g. `python313t.dll`.
- Restore mangling of Visual C++ runtime redistributable DLLs. The problem this was meant to solve has been found to have a different cause. Plus, it has been discovered that mangling these DLLs does have a benefit. These DLLs do not provide forward compatibility, and lack of name mangling can cause compatibility issues if a Python module ends up using an older version of a Visual C++ runtime redistributable DLL than the version it was built against.
- Clear the `/DEPENDENTLOADFLAG` value for any `.pyd` or vendored DLLs (except those added with `--add-dll`). This ensures that the default DLL search path for Python extension modules is not overridden.

## 1.7.2 <sub><sup>(_1 August 2024_)</sup></sub>
- Improve analysis of wheel tags. This improves support for future versions of Python through 3.99. It is expected that for most future Python releases, no explicit support will need to be implemented. 
- Add Documentation and Changelog links to PyPI.
- Don't mangle Visual C++ runtime redistributable DLLs. Mangling of these DLLs was added in version 1.3.3. More recent considerations have indicated that mangling these DLLs offers questionable benefit. Also, it is believed that at least one of these DLLs uses process-global state, and having 2 versions in the same process can cause DLL load errors.

## 1.7.1 <sub><sup>(_3 July 2024_)</sup></sub>
- Support for Python 3.13, including experimental free-threaded wheels.

## 1.7.0 <sub><sup>(_20 June 2024_)</sup></sub>
- Update tests to use Python 3.12.
- Describe name-mangling in more detail in the README.
- Rename `--ignore-in-wheel` to `--ignore-existing`. `--ignore-in-wheel` will continue to be supported
as an alias.
- Introduce the `--analyze-existing` option to vendor dependencies of DLLs that already exist in the wheel.

## 1.6.0 <sub><sup>(_17 April 2024_)</sup></sub>
- Introduce the `--include-imports` flag to vendor `.lib` import library files along with DLLs.

## 1.5.4 <sub><sup>(_7 March 2024_)</sup></sub>
- Support abi3 wheels for Python 3.9 and 3.10 for Windows ARM64.
- Fix regression where wheel contents were not compressed.

## 1.5.3 <sub><sup>(_5 March 2024_)</sup></sub>
- Support `SOURCE_DATE_EPOCH` environment variable for reproducible builds.
- Support docstrings delimited using 1 double-quote or 1 single-quote when inserting the `.py` patch.

## 1.5.2 <sub><sup>(_18 December 2023_)</sup></sub>
- Improve internal and external documentation.
- Fix `OSError: [Errno 22] Invalid argument` when using Windows Store version of Python.
- Fix error handling when calling kernel32 functions.

## 1.5.1 <sub><sup>(_14 September 2023_)</sup></sub>
- Copy wheel as-is to destination if no external dependencies are needed.
- Don't vendor DLLs required by `python_d.exe` for debug wheels.
- Place `.py` patch after header comment and shebang if either exists.
- Display warning if wheel seems to have a namespace package that's not specified in `--namespace-pkg`.
- Fix handling of special characters in filenames in `RECORD` file.

## 1.5.0 <sub><sup>(_8 August 2023_)</sup></sub>
- Make whitespace around the `.py` patch prettier.
- Use the term "overlay" in code and documentation to describe PE file trailing data.
- Ignore `.pyd` files in `.data` directory outside of `.data/purelib` and `.data/platlib`.
- Don't vendor debug versions of CPython DLLs (e.g. `python3_d.dll`).
- Introduce the `--include-symbols` option to vendor debug symbol files along with DLLs.

## 1.4.0 <sub><sup>(_20 July 2023_)</sup></sub>
- Introduce support for namespace packages with the `--namespace-pkg` option.
- Move "updating RECORD" message to verbose mode.

## 1.3.8 <sub><sup>(_20 June 2023_)</sup></sub>
- Remove unnecessary import from `__init__.py` patch.
- Update tests to account for removal of attribute certificate table when name-mangling, a change that first appeared in release 1.3.3.
- Ignore dependency from `msvcp140.dll` to `concrt140.dll` because this dependency appears to be unnecessary after Windows XP.

## 1.3.7 <sub><sup>(_16 May 2023_)</sup></sub>
- Provide the C source code for a delay-load import hook.
- Remove load order calculation. The `.load-order` file still exists to aid in loading DLLs for Python 3.7 or lower, but it no longer contains the DLLs in any particular order. This change was made previously in 1.3.3, was reverted in 1.3.4, and is now restored.
- Check for directory and file existence in the `__init__.py` patch. This improves compatibility with repackaging tools that relocate the vendored DLLs.
- Don't vendor `vcruntime140.dll` for PyPy3.10.

## 1.3.6 <sub><sup>(_18 April 2023_)</sup></sub>
- Use Unix-style line endings for `.load-order` file.
- Add `--no-diagnostic` flag to avoid writing diagnostic information to `DELVEWHEEL` metadata file.

## 1.3.5 <sub><sup>(_24 March 2023_)</sup></sub>
- Revert the improved support for delay-load DLLs. This change caused other problems, and delay-load DLLs don't seem to be used too widely anyway.
- Document that support for delay-load DLLs is limited.

## 1.3.4 <sub><sup>(_8 March 2023_)</sup></sub>
- Restore the load order calculation because it turns out to be necessary for improving support for delay-load DLLs.
- Improve support for delay-load DLLs.

## 1.3.3 <sub><sup>(_27 February 2023_)</sup></sub>
- Clarify the supported platforms in the README.
- Improve comments and docstrings.
- Remove load order calculation. The `.load-order` file still exists to aid in loading DLLs for Python 3.7 or lower, but it no longer contains the DLLs in any particular order.
- Preserve line endings when patching `__init__.py`.
- Remove attribute certificate table when name-mangling. This also removes the Visual C++ redistributable DLLs from the no-mangle list. They will now be name-mangled by default.

## 1.3.2 <sub><sup>(_21 February 2023_)</sup></sub>
- Fix the calculation for the `SizeOfImage` and `SizeOfInitializedData` PE headers during name-mangling.
- During name-mangling, if enough internal padding space exists within a DLL, use this space to write the new dependency names instead of creating a new PE section. This allows us to name-mangle the dependencies of a DLL containing trailing data as long as enough padding space exists.
- Remove `libwinpthread` from the default no-mangle list.

## 1.3.1 <sub><sup>(_16 February 2023_)</sup></sub>
- Improve error message if `--strip` fails to remove all trailing data.
- Correct the calculation that determines whether a DLL contains trailing data if the last entry in the PE section header does not correspond to the last section of the PE file.
- Remove the `machomachomangler` dependency. `delvewheel` now takes full responsibility for DLL name-mangling.

## 1.3.0 <sub><sup>(_10 February 2023_)</sup></sub>
- Use Unix line endings for the `RECORD` and `DELVEWHEEL` metadata files.
- Improve error message in name-mangling step when a DLL has trailing data.
- Preserve the order of paths specified with `--add-path`.
- Introduce the `--strip` flag to automatically strip DLLs with trailing data during the name-mangling step.

## 1.2.0 <sub><sup>(_7 January 2023_)</sup></sub>
- Drop support for Python 3.6. Python 3.7+ will be required to run `delvewheel` itself. Wheels with a target Python version of 3.6 can still be repaired.
- Don't vendor DLLs included with CPython 3.9 or 3.10 arm64 for wheels targeting those versions.
- Make the `DELVEWHEEL` metadata file more structured.
- Add tests for wheels that have no external DLL dependencies.
- Include `delvewheel` version in help menu.

## 1.1.4 <sub><sup>(_4 December 2022_)</sup></sub>
- Add Python 3.12 to trove classifiers.
- Don't vendor DLLs required by CPython 2.6, 3.2, and 3.3 for wheels targeting those versions.
- Validate DLL names provided as arguments.
- Improve Anaconda Python detection.
- Use wheel distribution name in hash for name-mangling.

## 1.1.3 <sub><sup>(_4 December 2022_)</sup></sub>
- Withdrawn due to a mistake in the release process.

## 1.1.2 <sub><sup>(_15 November 2022_)</sup></sub>
- For `abi3` wheels, don't include DLLs included with Python.
- Don't assume `vcruntime140_1.dll` is present for Python 3.8 x64.
- Don't vendor DLLs included with CPython 3.12.

## 1.1.1 <sub><sup>(_4 November 2022_)</sup></sub>
- Improve compatibility with PyInstaller. Repaired wheels no longer raise an error immediately if they can't find the vendored DLLs when in a PyInstaller environment.
- Remove the Visual C++ runtime redistributable directory from the default search path.

## 1.1.0 <sub><sup>(_14 October 2022_)</sup></sub>
- Revise lists of system DLLs.
- Introduce experimental support for repair of `win_arm64` wheels.
- Improve documentation and code style.
- Optimize the `__init__.py` patch for Python >= 3.10.
- Ensure that `delvewheel show` always shows the dependent DLLs that are not found.

## 1.0.1 <sub><sup>(_29 September 2022_)</sup></sub>
- Add unit tests for more Python versions and platforms.
- Avoid including `libpypy3.9-c.dll` when repairing a PyPy3.9 wheel.
- Avoid `OSError: [Errno 22] Invalid argument` during name-mangling step when running `delvewheel` in PyPy.

## 1.0.0 <sub><sup>(_26 September 2022_)</sup></sub>
- Label project as production/stable.
- Fix "relative import outside package" warning.
- Add unit tests.
- Make `delvewheel needed` output prettier.

## 0.0.25 <sub><sup>(_8 September 2022_)</sup></sub>
- Undo deprecation of `--no-mangle-all`. It will stay.

## 0.0.24 <sub><sup>(_2 September 2022_)</sup></sub>
- Don't mangle `ucrtbased.dll`.
- Fix DLL load error for Anaconda Python 3.8 and 3.9.

## 0.0.23 <sub><sup>(_17 August 2022_)</sup></sub>
- Increase hash length when name-mangling DLLs.
- Remove extra newline from output end.
- Document CPU architecture limitations.
- Document warning regarding `--add-dll`.
- Deprecate `--no-mangle-all`.

## 0.0.22 <sub><sup>(_28 April 2022_)</sup></sub>
- Improve performance of reading PE files.
- Print warnings from `pefile` at verbosity level 2.
- Disable the Anaconda workaround for Python 3.8.13.

## 0.0.21 <sub><sup>(_1 April 2022_)</sup></sub>
- Record command-line arguments in `DELVEWHEEL` file to aid in diagnosing issues.
- Don't vendor DLLs that are included with PyPy3.7 64-bit or PyPy2.7.

## 0.0.20 <sub><sup>(_20 February 2022_)</sup></sub>
- Remove the limitation where the bitness of Python interpreter must match the bitness of the wheel.
- Ensure that the search for `.pyd` files is case-insensitive. Previously, extension modules would be missed if the `.pyd` extension was not all lowercase.

## 0.0.19 <sub><sup>(_18 February 2022_)</sup></sub>
- Fix a bug where using `--add-dll` can cause failures during the name-mangling step.
- Fix a bug where `--ignore-in-wheel` does not take effect during a wheel repair.
- Allow `delvewheel` to run on non-Windows systems.
- Disable the Anaconda workaround on versions where Anaconda has fixed its bug.
- Do not start the `__init__.py` patch with `"""""""` if unnecessary.
- Document the limitations of `--ignore-in-wheel`.
- Don't vendor DLLs included with CPython 3.11 or PyPy3.8 for wheels targeting those versions.

## 0.0.18 <sub><sup>(_22 January 2022_)</sup></sub>
- Fix a parse error if `__init__.py` contains a docstring that uses triple single-quotes.
- Fix a parse error if `__init__.py` contains a docstring whose contents start with a double-quote.

## 0.0.17 <sub><sup>(_9 December 2021_)</sup></sub>
- Don't mangle `libwinpthread*.dll`.

## 0.0.16 <sub><sup>(_9 December 2021_)</sup></sub>
- Avoid adding `__init__.py` to a folder with the same name as a top-level module. This ensures that the module search order is unaffected by the wheel repair process.

## 0.0.15 <sub><sup>(_30 September 2021_)</sup></sub>
- Fix an issue with the Anaconda workaround where `CONDA_DLL_SEARCH_MODIFICATION_ENABLE` was not restored.

## 0.0.14 <sub><sup>(_5 August 2021_)</sup></sub>
- Work around a bug in Anaconda distribution of Python where `os.add_dll_directory()` has no effect.
- Don't vendor DLLs included with Python 3.10 for wheels targeting this version.

## 0.0.13 <sub><sup>(_12 July 2021_)</sup></sub>
- Continue searching when a DLL dependency of the wrong bitness is found.

## 0.0.12 <sub><sup>(_23 March 2021_)</sup></sub>
- Parse `__init__.py` correctly when comments precede the docstring.
- Fix `__init__.py` for Python < 3.8.

## 0.0.11 <sub><sup>(_15 February 2021_)</sup></sub>
- Introduce the `--ignore-in-wheel` flag.
- Avoid repairing wheels that were already repaired.
- Don't vendor DLLs that are already included with a Python installation.
- Add the Microsoft Visual C++ runtime redistributable directory to the DLL search path.

## 0.0.10 <sub><sup>(_6 February 2021_)</sup></sub>
- Ensure that vendored DLLs can be loaded when the wheel has a top-level module.
- Patch `__init__.py` correctly in a platlib wheel.
- Clarify the documentation for the `--no-dll` flag.

## 0.0.9 <sub><sup>(_26 January 2021_)</sup></sub>
- Use the `delvewheel` version number instead of random string when patching `__init__.py`.
- Correct the patching of `__init__.py` when it contains a `__future__` import.

## 0.0.8 <sub><sup>(_18 January 2021_)</sup></sub>
- Correct the parsing of `__init__.py` with docstring that starts or ends with whitespace.

## 0.0.7 <sub><sup>(_18 January 2021_)</sup></sub>
- Patch `__init__.py` correctly in a purelib wheel.
- Enforce incompatibility with non-Windows platforms.

## 0.0.6 <sub><sup>(_5 January 2021_)</sup></sub>
- Fix error running on Python 3.8 or earlier.

## 0.0.5 <sub><sup>(_4 January 2021_)</sup></sub>
- Improve error message if a DLL cannot be name-mangled.
- Don't mangle `msvcr*.dll`.
- Change `--add-path` to prepend to `PATH` instead of appending.

## 0.0.4 <sub><sup>(_27 December 2020_)</sup></sub>
- Correct case where `PATH` does not end with `;`.

## 0.0.3 <sub><sup>(_26 December 2020_)</sup></sub>
- Introduce `--no-mangle-all` option.
- Improve error message if DLL name mangling fails.
- Place vendored DLLs in a folder at the top level of the wheel.

## 0.0.2 <sub><sup>(_26 December 2020_)</sup></sub>
- Patch `__init__.py` correctly when it is nonempty initially and has no docstring.
- Clarify documentation for `--add-dll`.

## 0.0.1 <sub><sup>(_23 December 2020_)</sup></sub>
- First release.
