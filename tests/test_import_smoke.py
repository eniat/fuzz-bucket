def test_cli_entrypoint_imports():
    from fuzzer.core.cli import main
    assert callable(main)