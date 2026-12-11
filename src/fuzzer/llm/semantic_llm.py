import logging

from ..core.utility import get_cfg

cfg = get_cfg()
log = logging.getLogger(__name__)

def filterML(wordlistPath, prompt, similarityThreshold=cfg["llm"]["similarity"], util=None):
    """
        Filter a wordlist using semantic similarity to a prompt.
    """
    #Load wordlist
    try:
        with open(wordlistPath, 'r', encoding='utf-8') as f:
            payloads = [line.strip() for line in f if line.strip()]

    except Exception:
        log.debug("filterML: failed to read wordlist from %s", wordlistPath, exc_info=True)
        util.status("[-] Failed to read wordlist")
        raise

    if not payloads:
        log.debug("filterML: no payloads found, returning empty list")
        return []

    # Imported lazily so runs that do not use --llm need no ML stack installed
    try:
        from sentence_transformers import SentenceTransformer, util as sUtil
    except ImportError:
        if util:
            util.status('[-] sentence-transformers not installed. Install with: pip install -e ".[llm]"')
        log.warning("sentence-transformers not installed, --llm unavailable")
        raise

    # Load model ***subject to change***
    model = SentenceTransformer('all-MiniLM-L6-v2')

    # Prompt and payloads
    promptEnc = model.encode(prompt, convert_to_tensor=True)
    payloadEnc = model.encode(payloads, convert_to_tensor=True)

    # Compute similarity
    similarities = sUtil.cos_sim(promptEnc, payloadEnc)[0]

    # Filter payloads
    filtered = [payloads[i] for i in range(len(payloads)) if similarities[i] > similarityThreshold]

    return filtered