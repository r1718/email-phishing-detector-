from flask import Flask, render_template, request
from detector import score_risk

app = Flask(__name__)


@app.route('/', methods=['GET', 'POST'])
def index():
    analysis = None
    text = ''
    if request.method == 'POST':
        text = request.form.get('email_text', '')
        analysis = score_risk(text)
    return render_template('index.html', analysis=analysis, text=text)


if __name__ == '__main__':
    app.run(debug=True)
