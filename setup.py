from setuptools import find_packages, setup

setup(
    name="argus-ids",
    version="1.0.0",
    description="A network intrusion detection system with live packet analysis, "
    "a detection engine (port scan / host sweep / SYN burst / ARP mapping changes), and a real-time web dashboard.",
    packages=find_packages(exclude=["tests"]),
    include_package_data=True,
    package_data={
        "argus.dashboard": [
            "templates/*.html",
            "static/*.css",
            "static/*.js",
            "static/vendor/*.js",
        ]
    },
    install_requires=[
        "colorama>=0.4.6",
        "flask>=3.0.0",
    ],
    extras_require={
        "live": ["scapy>=2.5.0"],
        "test": ["pytest>=8.0.0"],
    },
    entry_points={
        "console_scripts": [
            "argus=argus.cli:main",
        ],
    },
    python_requires=">=3.9",
)
