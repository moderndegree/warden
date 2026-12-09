class InputError(ValueError):
    """The caller's input is invalid (a bad boundary or tag suffix). Its message is safe to return to the caller:
    it never contains the text under inspection."""
