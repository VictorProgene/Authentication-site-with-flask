from flask import Flask, render_template, request, url_for, redirect, flash, send_from_directory
from werkzeug.security import generate_password_hash, check_password_hash
from flask_sqlalchemy import SQLAlchemy
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column
from sqlalchemy import Integer, String
from flask_login import UserMixin, login_user, LoginManager, login_required, current_user, logout_user


app = Flask(__name__)
app.config['SECRET_KEY'] = 'secret-key-goes-here'

#Config Flask Login
login_manager = LoginManager()
login_manager.init_app(app)

# CREATE DATABASE


class Base(DeclarativeBase):
    pass


app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///users.db'
db = SQLAlchemy(model_class=Base)
db.init_app(app)

# CREATE TABLE IN DB


class User(UserMixin, db.Model): #For the login, added UserMixin for the user inherit from UserMixin
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    email: Mapped[str] = mapped_column(String(100), unique=True)
    password: Mapped[str] = mapped_column(String(100))
    name: Mapped[str] = mapped_column(String(1000))


with app.app_context():
    db.create_all()

@login_manager.user_loader
def load_user(user_id):
    return db.session.get(User, int(user_id))

@app.route('/')
def home():
    return render_template("index.html")


@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'GET':
        return render_template("register.html")
    elif request.method == 'POST':
        name = request.form['name']
        email = request.form['email']
        hashed_password = generate_password_hash(
            password=request.form['password'],
            method='pbkdf2:sha256',
            salt_length=8
        )

        # CREATE A NEW RECORD
        with app.app_context():
            # Create the record
            new_user = User(
                name=name,
                email=email,
                password=hashed_password,
            )

            db.session.add(new_user)
            db.session.commit()

        return redirect(url_for('home'))
        # return render_template("secrets.html", name=name.capitalize())



@app.route('/login', methods = ['GET', 'POST'])
def login():

    if request.method == 'POST':
        user = User.query.filter_by(email=request.form['email']).first() #Search user on Db by the E-amil on login form

        if user and check_password_hash(user.password, request.form['password']):

            login_user(user)

            return redirect(url_for('secrets'))
        elif not user:
            flash("That email does not exist.") #Flash a msg that tells user its e-amil or password is wrong
            return redirect(url_for('login'))
        elif not check_password_hash(user.password, request.form['password']):
            flash("Incorrect password.") #Flash a msg that tells user its e-amil or password is wrong
            return redirect(url_for('login'))

    return render_template("login.html")


@app.route('/secrets')
@login_required
def secrets():
    name = current_user.name
    return render_template("secrets.html", name=name.capitalize())


@app.route('/logout')
def logout():
    logout_user()
    return redirect(url_for('home'))


@app.route('/download')
@login_required
def download():
    return send_from_directory(
        directory='static/files',
        path='cheat_sheet.pdf',
        as_attachment=False
    )

@login_manager.user_loader
def load_user(user_id):
    return User.query.get(int(user_id))


if __name__ == "__main__":
    app.run(debug=True)
