def recover(oracle) -> dict[str, str]:
    info = oracle.info()
    volumes = info["known_volumes"]
    overlaps = info["known_overlaps"]
    results = {query["token"]: set(query["documents"]) for query in info["queries"]}
    names = {}

    def fits(token, keyword):
        # Each keyword was searched once, so a used keyword cannot be the answer again.
        if keyword in names.values():
            return False
        # The query must return as many documents as the keyword has.
        if len(results[token]) != volumes[keyword]:
            return False
        # It must also share the right number of documents with every query that already has a name.
        for other, name in names.items():
            if len(results[token] & results[other]) != overlaps[keyword][name]:
                return False
        return True

    # Name a query as soon as only one keyword fits. At the start only the volumes help.
    # Every new name gives one more overlap to compare, so more queries become clear.
    progress = True
    while progress:
        progress = False
        for token in results:
            if token in names:
                continue
            candidates = [keyword for keyword in volumes if fits(token, keyword)]
            if len(candidates) == 1:
                names[token] = candidates[0]
                progress = True
        if progress:
            print("queries with a name:", len(names))

    return names
