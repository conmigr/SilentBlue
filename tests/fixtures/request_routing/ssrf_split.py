def fetch(request):
    url = request.args.get("next")
    # Split assignment then outbound call — must still fire.
    return requests.get(url)
