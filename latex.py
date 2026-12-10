#! /usr/bin/env python3

import json

scannerMap = {"syft": "Syft", "trivy": "Trivy", "sbomtool": "sbom-tool", "bom": "bom", "scout": "Scout", "truth": "GT"}
mergeSources = {"npmcore": "npm", "mvnjar": "maven", "rustcrates": "rust"}

def latexTable(f, rows, image, target) -> None:
    sectionEnds = []
    for row in range(len(rows)):
        if rows[row][0] not in ["Base", ""]:
            sectionEnds.append(row-1)

        for col in range(len(rows[row])):
            if type(rows[row][col]) == float:
                rows[row][col] = f"${round(rows[row][col] * 100, 1)}\\%$"
            else:
                rows[row][col] = str(rows[row][col])

            # make first row bold
            if (row == 0) and rows[row][col] != "":
                rows[row][col] = f"\\textbf{{{rows[row][col]}}}"

    # make first row into two rows (so that generator heading can live above the generators)
    # first 3 columns are always base-measure-truth, rest are generators
    firstRow = [f"\\multirow{{2}}{{{"2em" if "GT" in t else "3em"}}}{{{t}}}" for t in rows[0][0:3]] + [f"\\multicolumn{{{len(rows[0])-3}}}{{c|}}{{Generator}}"]
    rows.insert(0, firstRow)
    rows[1][0:3] = ["", "", ""]
    sectionEnds = [n+1 for n in sectionEnds]

    # break up measure columns into multiple logical columns to separate ecosystem recalls in a nicer way
    for r in range(len(rows)):
        row = rows[r]
        if row[1] == "Recall":
            endidx = r + 1
            while endidx < len(rows) and "Recall" in rows[endidx][1]:
                endidx += 1
            row[1:2] = [f"\\multirow{{{endidx - r}}}{{2.5em}}{{Recall}}", "Total"]
            pass
        elif "---" in row[1]:
            row[1:2] = ["", row[1].split("---")[-1]]
            pass
        else:
            row[1] = f"\\multicolumn{{2}}{{l|}}{{{row[1]}}}"

    cols = len(rows[-1]) # last row is a better mesure for column count

    compacted = []
    for row in range(len(rows)):
        # logic for which column cline should start at
        start = 2 if "multicolumn" in rows[row][1] else 3
        start = 5 if row == 0 else start

        ending = f"\\cline{{{start}-{cols}}}" if row not in sectionEnds and row != len(rows)-1 else "\\hline"
        if row == 0:
            pass
        compacted.append("\t\t\t" + " & ".join(rows[row]) + " \\\\ " + ending)

    rqguess = "rq2" if target == "base" else "rq3"

    preamble = f"""\\begin{{table}}[!ht]
    \\caption{{{rqguess.upper()} results for {image}{f", {target}" if rqguess == "rq3" else ""}}}
    \\label{{{f"tab:res-{rqguess}-{image}{f"-{target}" if rqguess == "rq3" else ""}"}}}
    \\begin{{adjustbox}}{{center}}
        \\begin{{tabular}}{{{f"|{"|".join(["l" for _ in range(cols)])}|"}}}
            \\hline
"""
    postamble = """        \\end{tabular}
    \\end{adjustbox}
\\end{table}
"""

    f.write(f"{image} - {target}")
    f.write("\n")
    f.write(preamble)
    for row in compacted:
        f.write(row)
        f.write("\n")
    f.write(postamble)
    f.write("\n\n")

def collectRecalls(instance: dict) -> dict:
    tps = {}
    fns = {}
    sources = set()

    for tp in instance["tp_list"]:
        if tp["source"] not in sources:
            sources.add(tp["source"])
        if tp["source"] not in tps:
            tps[tp["source"]] = 0
        tps[tp["source"]] += 1

    for fn in instance["fn_list"]:
        if fn["source"] not in sources:
            sources.add(fn["source"])
        if fn["source"] not in fns:
            fns[fn["source"]] = 0
        fns[fn["source"]] += 1

    for source in sources:
        if source in mergeSources:
            target = mergeSources[source]
            if source in tps:
                if target not in tps:
                    tps[target] = 0
                tps[target] += tps[source]
                del tps[source]

            if source in fns:
                if target not in fns:
                    fns[target] = 0
                fns[target] += fns[source]
                del fns[source]

    for source in mergeSources:
        if source in sources:
            sources.remove(source)

    out = {}
    for source in sources:
        tp = tps[source] if source in tps else 0
        fn = fns[source] if source in fns else 0
        out[f"Recall---{source}"] = tp / (tp + fn) if tp + fn > 0 else 0

    return out

def getTruth(target: dict) -> dict:
    # truths are true positives + false negatives for any result
    scanner = list(target.keys())[0]

    return target[scanner]["tp_list"] + target[scanner]["fn_list"]

def printLatex(results: dict) -> None:
    output = {}

    for recipe in results:
        recipeParts = recipe.split("-")
        lang = "-".join(recipeParts[:-1]) if len(recipeParts) > 1 else recipe
        distro = recipeParts[-1] if len(recipeParts) > 1 else "default"

        if lang not in output:
            output[lang] = {}

        for target in results[recipe]:
            if target not in output[lang]:
                output[lang][target] = {}
            if distro not in output[lang][target]:
                output[lang][target][distro] = {}

            truth = getTruth(results[recipe][target])
            total = len(truth)
            perSource = {"Count": total, "Precision": "---", "Recall": total, }
            for entry in truth:
                transformedSource = mergeSources[entry["source"]] if entry["source"] in mergeSources else entry["source"]
                transformedSource = f"Recall---{transformedSource}"
                if transformedSource not in perSource:
                    perSource[transformedSource] = 0
                perSource[transformedSource] += 1

            output[lang][target][distro]["truth"] = perSource

            for scanner in results[recipe][target]:
                recalls = {}
                recalls["Count"] = results[recipe][target][scanner]["fp"] + results[recipe][target][scanner]["tp"]
                recalls["Precision"] = results[recipe][target][scanner]["precision"]
                recalls["Recall"] = results[recipe][target][scanner]["recall"]
                r2 = collectRecalls(results[recipe][target][scanner])
                if len(r2) > 1:
                    recalls.update(r2)

                output[lang][target][distro][scanner] = recalls

    with open("latex.txt", "w") as f:
        for lang in output:
            for target in output[lang]:
                rows = []
                # extract sbom scanners for this image-lang-target
                scans = list(list(output[lang][target].values())[0].keys())
                rows.append(["Base", "Measure"] + [scannerMap[sc] for sc in scans]) # first row

                for distro in output[lang][target]:
                    inv = {}
                    scanners = output[lang][target][distro]

                    # invert from scanner -> measure to measure -> scanner
                    for scanner in scanners:
                        for measure in scanners[scanner]:
                            if measure not in inv:
                                inv[measure] = {}
                            inv[measure][scanner] = scanners[scanner][measure]

                    # hack to sort apt and apk above other ecosystems in the results tables, mainly personal preference
                    measures = [measure for measure in inv]
                    measures[3:] = sorted(measures[3:], key=lambda x: "0" if ("apt" in x or "apk" in x) else x)

                    insideRows = [["", measure] + [inv[measure][scanner] if scanner in inv[measure] else "---" for scanner in scans] for measure in measures]
                    insideRows[0][0] = f"\\multirow{{{len(insideRows)}}}{{3em}}{{{distro.capitalize()}}}"

                    rows.extend(insideRows)
                latexTable(f, rows, lang, target)

def main() -> None:
    with open("report.json", "r") as f:
        report = json.load(f)

    printLatex(report)

if __name__ == "__main__":
    main()
