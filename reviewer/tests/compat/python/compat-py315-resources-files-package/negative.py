from importlib import resources


def data():
    return resources.files("myapp").joinpath("data.json").read_text()
