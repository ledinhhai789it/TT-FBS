"""Build uci_hourly_2014.npz (used by fl_base.make_data_uci) from the raw UCI dataset.

Source: UCI ElectricityLoadDiagrams20112014 (Trindade 2015, CC BY 4.0, doi:10.24432/C58C86),
https://archive.ics.uci.edu/static/public/321/electricityloaddiagrams20112014.zip -> LD2011_2014.txt
(370 clients, 15-minute values in kW, ';'-separated, ',' as decimal mark).

Steps (Sec. 7.2 of the paper):
  1. keep the 2014 rows 2014-01-01 00:00 ... 2014-12-31 23:45 (35,040 quarter-hours);
  2. aggregate to hourly values by summing four consecutive quarter-hours (8,760 hours);
  3. keep the clients with less than 1% zero HOURLY values in 2014 (341 of 370).
Checked: the output equals the npz used in the paper (same 341 columns, max abs difference 0.016,
float32 rounding).
Usage: python3 make_uci_npz.py [path/to/LD2011_2014.txt or the .zip]
"""
import sys, io, zipfile
import numpy as np
import pandas as pd

src = sys.argv[1] if len(sys.argv) > 1 else "LD2011_2014.txt"
if src.endswith(".zip"):
    zf = zipfile.ZipFile(src); name = [n for n in zf.namelist() if n.endswith("LD2011_2014.txt")][0]
    fh = io.TextIOWrapper(zf.open(name), encoding="utf-8")
else:
    fh = open(src, encoding="utf-8")
df = pd.read_csv(fh, sep=";", decimal=",", index_col=0, parse_dates=True, low_memory=False)
df = df.loc["2014-01-01 00:00:00":"2014-12-31 23:45:00"]
assert len(df) == 365 * 96, len(df)
H = df.to_numpy(np.float32).reshape(365 * 24, 4, -1).sum(axis=1)
keep = (H == 0).mean(axis=0) < 0.01
X = H[:, keep]
np.savez_compressed("uci_hourly_2014.npz", X=X, cols=np.array(df.columns[keep], dtype=object),
                    start=np.array("2014-01-01 00:00:00"))
print("clients kept:", X.shape[1], "of", keep.size, "| hours:", X.shape[0])
