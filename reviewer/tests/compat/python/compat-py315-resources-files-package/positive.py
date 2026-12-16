from importlib import resources


def data():
    # ruleid: compat-py315-resources-files-package
    return resources.files(package="myapp").joinpath("data.json").read_text()
