# app.py

from flask import Flask, render_template, request, redirect, url_for, session, flash, Response
from flask_mysqldb import MySQL
from flask_bcrypt import Bcrypt
from functools import wraps
import io
import csv

app = Flask(__name__)
bcrypt = Bcrypt(app)

# Load config from config.py
app.config.from_pyfile('config.py')

# Initialize MySQL
mysql = MySQL(app)

# --- DECORATORS for access control ---
def login_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'logged_in' not in session:
            flash('Please log in to access this page.', 'danger')
            return redirect(url_for('login'))
        return f(*args, **kwargs)
    return decorated_function

def admin_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'logged_in' not in session or session.get('role') != 'admin':
            flash('You do not have permission to access this page.', 'danger')
            return redirect(url_for('index'))
        return f(*args, **kwargs)
    return decorated_function

# --- CORE ROUTES ---
@app.route('/')
def index():
    return render_template('index.html')

@app.route('/register', methods=['GET', 'POST'])
def register():
    # Fetch blood groups at the beginning to be available for both GET and failed POST requests
    cur = mysql.connection.cursor()
    cur.execute("SELECT * FROM blood_groups")
    blood_groups = cur.fetchall()
    cur.close()

    if request.method == 'POST':
        name = request.form['name']
        email = request.form['email']
        phone = request.form['phone']
        blood_group_id = request.form['blood_group']
        password = request.form['password']
        confirm_password = request.form['confirm_password']

        if password != confirm_password:
            flash('Passwords do not match!', 'danger')
            # Pass blood_groups back to the template on failure
            return render_template('register.html', blood_groups=blood_groups)

        hashed_password = bcrypt.generate_password_hash(password).decode('utf-8')

        cur = mysql.connection.cursor()
        # Check if user already exists
        cur.execute("SELECT * FROM users WHERE email = %s OR phone = %s", (email, phone))
        if cur.fetchone():
            flash('An account with this email or phone already exists.', 'warning')
            cur.close()
            return redirect(url_for('register'))

        cur.execute(
            "INSERT INTO users(name, email, phone, password, blood_group_id, role) VALUES(%s, %s, %s, %s, %s, %s)",
            (name, email, phone, hashed_password, blood_group_id, 'donor') # Default new users to donor
        )
        mysql.connection.commit()
        cur.close()

        flash('You have successfully registered! Please log in.', 'success')
        return redirect(url_for('login'))

    # For GET request, render the form with blood groups
    return render_template('register.html', blood_groups=blood_groups)

@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        email = request.form['email']
        password_candidate = request.form['password']

        cur = mysql.connection.cursor()
        cur.execute("SELECT * FROM users WHERE email = %s", [email])
        data = cur.fetchone()
        cur.close()

        if data:
            password_hash_from_db = data[4]
            
            if bcrypt.check_password_hash(password_hash_from_db, password_candidate):
                session['logged_in'] = True
                session['user_id'] = data[0]
                session['name'] = data[1]
                session['role'] = data[7]

                flash('You are now logged in.', 'success')
                if session['role'] == 'admin':
                    return redirect(url_for('dashboard_admin'))
                else:
                    return redirect(url_for('dashboard_user'))
            else:
                flash('Invalid password.', 'danger')
                return render_template('login.html')
        else:
            flash('Email not found.', 'danger')
            return render_template('login.html')

    return render_template('login.html')

@app.route('/logout')
@login_required
def logout():
    session.clear()
    flash('You are now logged out.', 'success')
    return redirect(url_for('login'))

# --- USER DASHBOARD AND FEATURES ---
@app.route('/dashboard')
@login_required
def dashboard_user():
    if session['role'] == 'admin':
        return redirect(url_for('dashboard_admin'))
    
    return render_template('dashboard_user.html')

@app.route('/profile', methods=['GET', 'POST'])
@login_required
def profile():
    user_id = session['user_id']
    cur = mysql.connection.cursor()

    if request.method == 'POST':
        phone = request.form['phone']
        address = request.form['address']
        is_available = 'is_available' in request.form

        cur.execute(
            "UPDATE users SET phone = %s, address = %s, is_available = %s WHERE id = %s",
            (phone, address, is_available, user_id)
        )
        mysql.connection.commit()
        flash('Profile updated successfully!', 'success')
        cur.close()
        return redirect(url_for('profile'))

    cur.execute("SELECT u.*, bg.group_name FROM users u LEFT JOIN blood_groups bg ON u.blood_group_id = bg.id WHERE u.id = %s", [user_id])
    user_data = cur.fetchone()
    cur.close()
    return render_template('profile.html', user=user_data)

@app.route('/blood_request', methods=['GET', 'POST'])
@login_required
def blood_request():
    if request.method == 'POST':
        blood_group_id = request.form['blood_group']
        quantity = request.form['quantity']
        location = request.form['location']
        reason = request.form['reason']
        requester_id = session['user_id']

        cur = mysql.connection.cursor()
        cur.execute(
            "INSERT INTO blood_requests(requester_id, blood_group_id, quantity_in_units, location, reason) VALUES(%s, %s, %s, %s, %s)",
            (requester_id, blood_group_id, quantity, location, reason)
        )
        mysql.connection.commit()
        cur.close()
        flash('Blood request submitted successfully.', 'success')
        return redirect(url_for('dashboard_user'))

    cur = mysql.connection.cursor()
    cur.execute("SELECT * FROM blood_groups")
    blood_groups = cur.fetchall()
    cur.close()
    return render_template('blood_request.html', blood_groups=blood_groups)
    
@app.route('/search_donors')
@login_required
def search_donors():
    cur = mysql.connection.cursor()
    cur.execute("""
        SELECT u.name, u.email, u.phone, bg.group_name, u.address 
        FROM users u 
        JOIN blood_groups bg ON u.blood_group_id = bg.id
        WHERE u.role = 'donor' AND u.is_available = TRUE
    """)
    donors = cur.fetchall()
    cur.close()
    return render_template('search_donors.html', donors=donors)

# --- ADMIN ROUTES ---
@app.route('/admin/dashboard')
@admin_required
def dashboard_admin():
    cur = mysql.connection.cursor()
    
    cur.execute("SELECT COUNT(*) FROM users")
    total_users = cur.fetchone()[0]
    
    cur.execute("SELECT COUNT(*) FROM users WHERE role='donor'")
    total_donors = cur.fetchone()[0]
    
    cur.execute("SELECT COUNT(*) FROM blood_requests WHERE status='Pending'")
    pending_requests = cur.fetchone()[0]
    
    cur.close()
    
    stats = {
        'total_users': total_users,
        'total_donors': total_donors,
        'pending_requests': pending_requests
    }
    
    return render_template('dashboard_admin.html', stats=stats)

@app.route('/admin/users')
@admin_required
def admin_user_list():
    cur = mysql.connection.cursor()
    cur.execute("""
        SELECT u.id, u.name, u.email, u.phone, bg.group_name, u.role, u.is_available 
        FROM users u 
        LEFT JOIN blood_groups bg ON u.blood_group_id = bg.id
    """)
    users = cur.fetchall()
    cur.close()
    return render_template('admin_user_list.html', users=users)

@app.route('/admin/user/edit/<int:user_id>', methods=['GET', 'POST'])
@admin_required
def edit_user(user_id):
    cur = mysql.connection.cursor()
    
    if request.method == 'POST':
        name = request.form['name']
        email = request.form['email']
        phone = request.form['phone']
        role = request.form['role']
        blood_group_id = request.form['blood_group']
        is_available = 'is_available' in request.form

        cur.execute("""
            UPDATE users 
            SET name = %s, email = %s, phone = %s, role = %s, blood_group_id = %s, is_available = %s
            WHERE id = %s
        """, (name, email, phone, role, blood_group_id, is_available, user_id))
        
        mysql.connection.commit()
        cur.close()
        
        flash('User has been updated successfully!', 'success')
        return redirect(url_for('admin_user_list'))

    cur.execute("SELECT * FROM users WHERE id = %s", [user_id])
    user = cur.fetchone()

    cur.execute("SELECT * FROM blood_groups")
    blood_groups = cur.fetchall()
    
    cur.close()
    
    return render_template('admin_edit_user.html', user=user, blood_groups=blood_groups)

@app.route('/admin/user/delete/<int:user_id>', methods=['POST'])
@admin_required
def delete_user(user_id):
    if user_id == session['user_id']:
        flash('You cannot delete your own admin account.', 'danger')
        return redirect(url_for('admin_user_list'))

    cur = mysql.connection.cursor()
    cur.execute("DELETE FROM users WHERE id = %s", [user_id])
    mysql.connection.commit()
    cur.close()
    
    flash('User has been deleted successfully.', 'success')
    return redirect(url_for('admin_user_list'))

@app.route('/admin/requests')
@admin_required
def manage_requests():
    cur = mysql.connection.cursor()
    cur.execute("""
        SELECT 
            br.id, u.name as requester_name, bg.group_name, 
            br.quantity_in_units, br.location, br.reason, br.status, br.request_date
        FROM blood_requests br
        JOIN users u ON br.requester_id = u.id
        JOIN blood_groups bg ON br.blood_group_id = bg.id
        ORDER BY br.request_date DESC
    """)
    requests = cur.fetchall()
    cur.close()
    return render_template('admin_manage_requests.html', requests=requests)

@app.route('/admin/requests/update_status/<int:request_id>', methods=['POST'])
@admin_required
def update_request_status(request_id):
    new_status = request.form.get('status')
    if new_status in ['Pending', 'Approved', 'Rejected']:
        cur = mysql.connection.cursor()
        cur.execute("UPDATE blood_requests SET status = %s WHERE id = %s", (new_status, request_id))
        mysql.connection.commit()
        cur.close()
        flash(f'Request #{request_id} status updated to {new_status}.', 'success')
    else:
        flash('Invalid status.', 'danger')
    return redirect(url_for('manage_requests'))

@app.route('/admin/inventory', methods=['GET', 'POST'])
@admin_required
def manage_inventory():
    cur = mysql.connection.cursor()

    if request.method == 'POST':
        blood_group_id = request.form.get('blood_group_id')
        units = request.form.get('units')
        
        cur.execute("SELECT * FROM blood_inventory WHERE blood_group_id = %s", [blood_group_id])
        inventory_item = cur.fetchone()

        if inventory_item:
            cur.execute("UPDATE blood_inventory SET units_available = %s WHERE blood_group_id = %s", (units, blood_group_id))
        else:
            cur.execute("INSERT INTO blood_inventory (blood_group_id, units_available) VALUES (%s, %s)", (blood_group_id, units))
        
        mysql.connection.commit()
        flash('Blood inventory updated successfully!', 'success')
        cur.close()
        return redirect(url_for('manage_inventory'))

    cur.execute("""
        SELECT bg.group_name, bi.units_available, bg.id as blood_group_id
        FROM blood_groups bg
        LEFT JOIN blood_inventory bi ON bg.id = bi.blood_group_id
        ORDER BY bg.id
    """)
    inventory = cur.fetchall()

    cur.execute("SELECT id, group_name FROM blood_groups")
    all_blood_groups = cur.fetchall()

    cur.close()
    return render_template('admin_inventory.html', inventory=inventory, all_blood_groups=all_blood_groups)

@app.route('/admin/reports/export_donors')
@admin_required
def export_donors_report():
    cur = mysql.connection.cursor()
    cur.execute("""
        SELECT u.name, u.email, u.phone, bg.group_name, u.address, u.is_available
        FROM users u
        LEFT JOIN blood_groups bg ON u.blood_group_id = bg.id
        WHERE u.role = 'donor'
    """)
    donors = cur.fetchall()
    cur.close()

    output = io.StringIO()
    writer = csv.writer(output)
    
    writer.writerow(['Name', 'Email', 'Phone', 'Blood Group', 'Address', 'Available'])
    
    for donor in donors:
        donor_list = list(donor)
        donor_list[5] = 'Yes' if donor[5] else 'No'
        writer.writerow(donor_list)
    
    output.seek(0)
    
    return Response(
        output,
        mimetype="text/csv",
        headers={"Content-Disposition": "attachment;filename=donors_report.csv"}
    )

if __name__ == '__main__':
    app.run(debug=True)