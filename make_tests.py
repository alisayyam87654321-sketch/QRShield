import qrcode

tests = {
    "redirect_test1.png": "https://example.com",
    "redirect_test2.png": "https://httpbin.org/redirect/2",

    "redirect_test3.png": "http://httpbin.org/redirect/2"
}

for filename, url in tests.items():
    img = qrcode.make(url)
    img.save(filename)
    print("Generated:", filename)
