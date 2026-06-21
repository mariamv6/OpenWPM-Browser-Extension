const pageStates = {};

function cleanUrl(url) {
	try {
		const parsed = new URL(url);
		let clean = parsed.origin + parsed.pathname;
		if (clean.endsWith('/') && clean.length > parsed.origin.length + 1) {
			clean = clean.slice(0, -1);
		}
		return clean.toLowerCase();
	} catch (e) {
		return url.toLowerCase();
	}
}

chrome.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
	if (changeInfo.status === 'complete' && tab.url) {
		const url = tab.url;
		const cleanUrlStr = cleanUrl(url);

		if (url.startsWith('chrome://') || url.startsWith('about:')) {
			pageStates[cleanUrlStr] = "idle";
			return;
		}

		if (pageStates[cleanUrlStr] !== undefined) {
			console.log(`${cleanUrlStr} already exists with state: ${pageStates[cleanUrlStr]}.`);
			return;
		}

		pageStates[cleanUrlStr] = 'loading';
		notifyPopup(cleanUrlStr, 'loading');

		console.log(`Launching analysis for: ${cleanUrlStr}`);

		fetch(`http://127.0.0.1:8000/analyze?url=${encodeURIComponent(url)}`)
			.then(response => response.json())
			.then(data => {
				if (data.status === 'success') {
					console.log(`Analysis successful for: ${cleanUrlStr}`);
					pageStates[cleanUrlStr] = 'success';
					notifyPopup(cleanUrlStr, 'success');
					console.log(`PageState for ${cleanUrlStr}: ${pageStates[cleanUrlStr]}`);
				} else {
					console.error(`Returned error for: ${cleanUrlStr}:`, data.message);
					pageStates[cleanUrlStr] = 'error';
					notifyPopup(cleanUrlStr, 'error');
				}
			})
			.catch(err => {
				console.error(`Connection error for: ${cleanUrlStr}:`, err);
				pageStates[cleanUrlStr] = 'error';
				notifyPopup(cleanUrlStr, 'error');
			});
	}
});

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
    
    if (message.action === "synchronizing_state_popup" && message.url) {
        const cleanUrlStr = cleanUrl(message.url);
        const localState = pageStates[cleanUrlStr];
        const serverState = message.serverStatus;

        console.log(`Synchronizing for ${cleanUrlStr}. Local: ${localState} | Server: ${serverState}`);

        if (localState === 'loading') {
            sendResponse({ status: "loading" });
            return false;
        }

        if (serverState === 'success') {
            pageStates[cleanUrlStr] = 'success';
            sendResponse({ status: "success" });
            return false;
        }

        console.warn(`Crawling: ${cleanUrlStr}`);
        
        pageStates[cleanUrlStr] = 'loading';
        notifyPopup(cleanUrlStr, 'loading');

        fetch(`http://127.0.0.1:8000/analyze?url=${encodeURIComponent(message.rawUrl || message.url)}`)
            .then(res => res.json())
            .then(data => {
                pageStates[cleanUrlStr] = (data.status === 'success') ? 'success' : 'error';
                notifyPopup(cleanUrlStr, pageStates[cleanUrlStr]);
            })
            .catch(() => {
                pageStates[cleanUrlStr] = 'error';
                notifyPopup(cleanUrlStr, 'error');
            });

        sendResponse({ status: "loading" });
        return false; 
    }
});

function notifyPopup(url, status) {
	chrome.runtime.sendMessage({
		action: "statusUpdated",
		url: url,
		status: status
	}, (response) => {
		if (chrome.runtime.lastError) {
		}
	});
}