def test_cli_entrypoint_imports():
    from fuzzbucket.core.cli import main
    assert callable(main)
