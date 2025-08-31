from setuptools import setup, Extension, find_packages
from Cython.Build import cythonize

setup(
    # ext_modules = cythonize(["*.pyx"]),
    name="Kitsune-py",
    version="0.1.0",
    packages=find_packages(),
    ext_modules=cythonize(["AfterImage_extrapolate.pyx"]),
    # You can add other metadata parameters as needed
)
